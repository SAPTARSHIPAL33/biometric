#include "UnlockCredential.h"
#include "UnlockProvider.h"
#include "common.h"
#include "guid.h"

#include <dpapi.h>
#include <ntsecapi.h>
#include <objidl.h>
#include <gdiplus.h>
#include <shlwapi.h>
#include <strsafe.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <functional>
#include <new>
#include <string>
#include <vector>

namespace
{
constexpr const wchar_t* kDefaultCredsPath = L"C:\\ProgramData\\BiometricUnlock\\creds.dat";

// Renders the native Windows 11 "Segoe Fluent Icons" fingerprint glyph (U+E928)
// onto a transparent 32bpp PARGB GDI+ canvas and passes locked pixel rows to the caller.
bool RenderFingerprintCanvas(
    int size,
    const std::function<void(const Gdiplus::BitmapData&)>& onLockedPixels)
{
    Gdiplus::GdiplusStartupInput gdiplusStartupInput;
    ULONG_PTR gdiplusToken = 0;
    if (Gdiplus::GdiplusStartup(&gdiplusToken, &gdiplusStartupInput, nullptr) != Gdiplus::Ok)
    {
        return false;
    }

    bool ok = false;
    {
        Gdiplus::Bitmap canvas(size, size, PixelFormat32bppPARGB);
        if (canvas.GetLastStatus() == Gdiplus::Ok)
        {
            Gdiplus::Graphics g(&canvas);
            g.Clear(Gdiplus::Color(0, 0, 0, 0));
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);

            Gdiplus::FontFamily family(L"Segoe Fluent Icons");
            Gdiplus::FontFamily fallbackFamily(L"Segoe MDL2 Assets");
            const Gdiplus::FontFamily* activeFamily =
                (family.GetLastStatus() == Gdiplus::Ok) ? &family : &fallbackFamily;

            Gdiplus::Font font(activeFamily, size * 0.53f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
            Gdiplus::SolidBrush whiteBrush(Gdiplus::Color(255, 255, 255, 255));
            Gdiplus::StringFormat sf;
            sf.SetAlignment(Gdiplus::StringAlignmentCenter);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

            const wchar_t glyph[2] = { L'\xE928', L'\0' };
            Gdiplus::RectF rect(0.0f, 0.0f, static_cast<Gdiplus::REAL>(size), static_cast<Gdiplus::REAL>(size));
            g.DrawString(glyph, 1, &font, rect, &sf, &whiteBrush);

            Gdiplus::Rect lockRect(0, 0, size, size);
            Gdiplus::BitmapData bmpData{};
            if (canvas.LockBits(&lockRect, Gdiplus::ImageLockModeRead, PixelFormat32bppPARGB, &bmpData) == Gdiplus::Ok)
            {
                onLockedPixels(bmpData);
                canvas.UnlockBits(&bmpData);
                ok = true;
            }
        }
    }

    Gdiplus::GdiplusShutdown(gdiplusToken);
    return ok;
}

HBITMAP CreateFingerprintBitmap()
{
    constexpr int kSize = 128;
    HBITMAP hResult = nullptr;

    RenderFingerprintCanvas(kSize, [&](const Gdiplus::BitmapData& bmpData)
    {
        BITMAPV5HEADER bi{};
        bi.bV5Size        = sizeof(BITMAPV5HEADER);
        bi.bV5Width       = kSize;
        bi.bV5Height      = -kSize;
        bi.bV5Planes      = 1;
        bi.bV5BitCount    = 32;
        bi.bV5Compression = BI_BITFIELDS;
        bi.bV5RedMask     = 0x00FF0000;
        bi.bV5GreenMask   = 0x0000FF00;
        bi.bV5BlueMask    = 0x000000FF;
        bi.bV5AlphaMask   = 0xFF000000;
        bi.bV5CSType      = LCS_sRGB;

        void* dibBits = nullptr;
        HDC hdc = GetDC(nullptr);
        hResult = CreateDIBSection(
            hdc,
            reinterpret_cast<BITMAPINFO*>(&bi),
            DIB_RGB_COLORS,
            &dibBits,
            nullptr,
            0);
        if (hdc)
        {
            ReleaseDC(nullptr, hdc);
        }

        if (hResult && dibBits)
        {
            const auto* src = static_cast<const BYTE*>(bmpData.Scan0);
            auto* dst = static_cast<BYTE*>(dibBits);
            const size_t rowBytes = static_cast<size_t>(kSize) * 4;
            for (int y = 0; y < kSize; ++y)
            {
                std::memcpy(dst + y * rowBytes, src + y * bmpData.Stride, rowBytes);
            }
        }
        else if (hResult)
        {
            DeleteObject(hResult);
            hResult = nullptr;
        }
    });

    return hResult;
}

// Builds a CoTaskMemAlloc'd packed 32bpp BGRA BITMAPINFO buffer for ICredentialProviderCredential3::GetBitmapBufferValue
// so LogonUI preserves full alpha transparency.
HRESULT CreateFingerprintBitmapBuffer(DWORD* outSize, BYTE** outBuffer)
{
    if (!outSize || !outBuffer)
    {
        return E_INVALIDARG;
    }
    *outSize = 0;
    *outBuffer = nullptr;

    constexpr int kSize = 128;
    HRESULT hr = E_FAIL;

    RenderFingerprintCanvas(kSize, [&](const Gdiplus::BitmapData& bmpData)
    {
        const DWORD rowBytes = static_cast<DWORD>(kSize) * 4;
        const DWORD pixelBytes = rowBytes * static_cast<DWORD>(kSize);
        const DWORD totalBytes = static_cast<DWORD>(sizeof(BITMAPINFOHEADER)) + pixelBytes;

        BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(totalBytes));
        if (!buf)
        {
            hr = E_OUTOFMEMORY;
            return;
        }

        ZeroMemory(buf, totalBytes);
        auto* bih = reinterpret_cast<BITMAPINFOHEADER*>(buf);
        bih->biSize        = sizeof(BITMAPINFOHEADER);
        bih->biWidth       = kSize;
        bih->biHeight      = kSize; // standard bottom-up CF_DIB layout
        bih->biPlanes      = 1;
        bih->biBitCount    = 32;
        bih->biCompression = BI_RGB;
        bih->biSizeImage   = pixelBytes;

        const auto* src = static_cast<const BYTE*>(bmpData.Scan0);
        BYTE* dst = buf + sizeof(BITMAPINFOHEADER);
        for (int y = 0; y < kSize; ++y)
        {
            const int srcRow = (kSize - 1) - y;
            std::memcpy(dst + y * rowBytes, src + srcRow * bmpData.Stride, rowBytes);
        }

        *outSize = totalBytes;
        *outBuffer = buf;
        hr = S_OK;
    });

    return hr;
}

bool InterruptibleSleepMs(const std::atomic<bool>& cancelFlag, const std::atomic<bool>& forceFlag, DWORD totalMs)
{
    constexpr DWORD kStepMs = 100;
    DWORD elapsed = 0;
    while (elapsed < totalMs)
    {
        if (cancelFlag.load() || forceFlag.load())
        {
            return !cancelFlag.load();
        }
        DWORD chunk = (totalMs - elapsed < kStepMs) ? (totalMs - elapsed) : kStepMs;
        Sleep(chunk);
        elapsed += chunk;
    }
    return !cancelFlag.load();
}

bool IsInputDesktopWinlogon()
{
    HDESK hInput = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!hInput)
    {
        return false;
    }

    wchar_t name[128]{};
    DWORD needed = 0;
    BOOL ok = GetUserObjectInformationW(hInput, UOI_NAME, name, sizeof(name), &needed);
    CloseHandle(hInput);
    if (!ok)
    {
        return false;
    }
    return (_wcsicmp(name, L"Winlogon") == 0);
}

bool IsSignInScreenFocused()
{
    if (!IsInputDesktopWinlogon())
    {
        return false;
    }

    HWND fg = GetForegroundWindow();
    if (!fg)
    {
        return false;
    }

    DWORD fgPid = 0;
    GetWindowThreadProcessId(fg, &fgPid);
    return (fgPid == GetCurrentProcessId());
}

bool GetCurrentLastInputTime(DWORD& outTick)
{
    LASTINPUTINFO lii{};
    lii.cbSize = sizeof(lii);
    if (!GetLastInputInfo(&lii))
    {
        return false;
    }
    outTick = lii.dwTime;
    return true;
}

bool WaitForLockCurtainDismissed(
    const std::atomic<bool>& cancelFlag,
    const std::atomic<bool>& forceFlag,
    ULONGLONG createdTick)
{
    // If our tile was selected well after lock/boot initialization (e.g. user clicked
    // Sign-in options -> Mobile Biometric Unlock), fire immediately.
    if (forceFlag.load() || (GetTickCount64() - createdTick) >= 1500ULL)
    {
        return !cancelFlag.load();
    }

    // Tile was auto-selected by Windows immediately when locking (Win+L) or booting.
    // Wait briefly for Win+L key release to settle, then wait until the lock curtain
    // is dismissed or new keyboard/mouse input wakes the sign-in screen.
    if (!InterruptibleSleepMs(cancelFlag, forceFlag, 1200))
    {
        return false;
    }
    if (forceFlag.load())
    {
        return !cancelFlag.load();
    }

    const bool focusedAtLock = IsSignInScreenFocused();
    DWORD baselineInput = 0;
    const bool hasBaselineInput = GetCurrentLastInputTime(baselineInput);

    while (!cancelFlag.load())
    {
        if (forceFlag.load())
        {
            return true;
        }

        const bool focusedNow = IsSignInScreenFocused();
        if (!focusedAtLock)
        {
            // LockApp / Default desktop was covering LogonUI; trigger as soon as LogonUI takes focus.
            if (focusedNow)
            {
                return true;
            }
        }
        else if (focusedNow)
        {
            // LogonUI already owned focus behind the lock curtain; wait for new user input.
            DWORD currentInput = 0;
            if (hasBaselineInput && GetCurrentLastInputTime(currentInput) && currentInput != baselineInput)
            {
                return true;
            }
        }

        Sleep(150);
    }

    return false;
}

void WipeString(std::string& s)
{
    if (!s.empty())
    {
        SecureZeroMemory(s.data(), s.size());
        s.clear();
    }
}

void WipeWString(std::wstring& s)
{
    if (!s.empty())
    {
        SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
        s.clear();
    }
}

bool Utf8ToWide(const std::string& utf8, std::wstring& outWide)
{
    if (utf8.empty())
    {
        outWide.clear();
        return true;
    }

    int needed = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        nullptr,
        0);
    if (needed <= 0)
    {
        return false;
    }

    outWide.resize(static_cast<size_t>(needed));
    int written = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        outWide.data(),
        needed);
    if (written <= 0)
    {
        WipeWString(outWide);
        return false;
    }
    return true;
}

bool AppendUtf8Codepoint(uint32_t cp, std::string& out)
{
    if (cp <= 0x7F)
    {
        out.push_back(static_cast<char>(cp));
    }
    else if (cp <= 0x7FF)
    {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else if (cp <= 0xFFFF)
    {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else if (cp <= 0x10FFFF)
    {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else
    {
        return false;
    }
    return true;
}

bool ParseHex4(const std::string& s, size_t pos, uint32_t& out)
{
    if (pos + 4 > s.size())
    {
        return false;
    }
    uint32_t val = 0;
    for (size_t i = 0; i < 4; ++i)
    {
        unsigned char c = static_cast<unsigned char>(s[pos + i]);
        val <<= 4;
        if (c >= '0' && c <= '9') val |= (c - '0');
        else if (c >= 'a' && c <= 'f') val |= (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') val |= (c - 'A' + 10);
        else return false;
    }
    out = val;
    return true;
}

bool ExtractJsonStringField(const std::string& json, const char* key, std::string& outValue)
{
    std::string pattern = std::string("\"") + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos)
    {
        return false;
    }

    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos)
    {
        return false;
    }
    ++pos;

    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos])))
    {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '"')
    {
        return false;
    }
    ++pos;

    std::string result;
    while (pos < json.size())
    {
        char ch = json[pos++];
        if (ch == '"')
        {
            outValue = std::move(result);
            return true;
        }
        if (ch == '\\')
        {
            if (pos >= json.size())
            {
                WipeString(result);
                return false;
            }
            char esc = json[pos++];
            switch (esc)
            {
            case '"':  result.push_back('"');  break;
            case '\\': result.push_back('\\'); break;
            case '/':  result.push_back('/');  break;
            case 'b':  result.push_back('\b'); break;
            case 'f':  result.push_back('\f'); break;
            case 'n':  result.push_back('\n'); break;
            case 'r':  result.push_back('\r'); break;
            case 't':  result.push_back('\t'); break;
            case 'u':
            {
                uint32_t code = 0;
                if (!ParseHex4(json, pos, code))
                {
                    WipeString(result);
                    return false;
                }
                pos += 4;
                if (code >= 0xD800 && code <= 0xDBFF && pos + 6 <= json.size() &&
                    json[pos] == '\\' && json[pos + 1] == 'u')
                {
                    uint32_t low = 0;
                    if (ParseHex4(json, pos + 2, low) && low >= 0xDC00 && low <= 0xDFFF)
                    {
                        pos += 6;
                        code = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                    }
                }
                if (!AppendUtf8Codepoint(code, result))
                {
                    WipeString(result);
                    return false;
                }
                break;
            }
            default:
                result.push_back(esc);
                break;
            }
        }
        else
        {
            result.push_back(ch);
        }
    }

    WipeString(result);
    return false;
}

bool LoadDpapiCredentials(
    const wchar_t* path,
    std::wstring& outDomain,
    std::wstring& outUsername,
    std::wstring& outPassword)
{
    HANDLE hFile = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0 || fileSize.QuadPart > 1024 * 1024)
    {
        CloseHandle(hFile);
        return false;
    }

    std::vector<BYTE> encrypted(static_cast<size_t>(fileSize.QuadPart));
    DWORD bytesRead = 0;
    BOOL readOk = ReadFile(
        hFile,
        encrypted.data(),
        static_cast<DWORD>(encrypted.size()),
        &bytesRead,
        nullptr);
    CloseHandle(hFile);

    if (!readOk || bytesRead != encrypted.size())
    {
        return false;
    }

    DATA_BLOB inBlob{};
    inBlob.cbData = static_cast<DWORD>(encrypted.size());
    inBlob.pbData = encrypted.data();

    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(
            &inBlob,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &outBlob))
    {
        return false;
    }

    std::string jsonUtf8(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);

    std::string domainUtf8;
    std::string userUtf8;
    std::string passUtf8;

    bool parsed =
        ExtractJsonStringField(jsonUtf8, "domain", domainUtf8) &&
        ExtractJsonStringField(jsonUtf8, "username", userUtf8) &&
        ExtractJsonStringField(jsonUtf8, "password", passUtf8);

    WipeString(jsonUtf8);

    bool converted = false;
    if (parsed && !userUtf8.empty() && !passUtf8.empty())
    {
        converted =
            Utf8ToWide(domainUtf8, outDomain) &&
            Utf8ToWide(userUtf8, outUsername) &&
            Utf8ToWide(passUtf8, outPassword);
    }

    WipeString(domainUtf8);
    WipeString(userUtf8);
    WipeString(passUtf8);

    if (!converted)
    {
        WipeWString(outDomain);
        WipeWString(outUsername);
        WipeWString(outPassword);
        return false;
    }
    return true;
}

bool RetrieveNegotiateAuthPackage(ULONG& outPackage)
{
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status < 0 || !hLsa)
    {
        return false;
    }

    char pkgName[] = "Negotiate";
    LSA_STRING lsaPkg{};
    lsaPkg.Buffer = pkgName;
    lsaPkg.Length = static_cast<USHORT>(std::strlen(pkgName));
    lsaPkg.MaximumLength = lsaPkg.Length + 1;

    status = LsaLookupAuthenticationPackage(hLsa, &lsaPkg, &outPackage);
    LsaDeregisterLogonProcess(hLsa);
    return (status >= 0);
}

// Packs domain, username, and password into a self-relative KERB_INTERACTIVE_UNLOCK_LOGON
// buffer allocated via CoTaskMemAlloc (required by Winlogon / LSA).
HRESULT PackKerbInteractiveUnlockLogon(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& password,
    BYTE** outBuffer,
    DWORD* outSize)
{
    if (!outBuffer || !outSize)
    {
        return E_INVALIDARG;
    }
    *outBuffer = nullptr;
    *outSize = 0;

    const DWORD domainBytes = static_cast<DWORD>(domain.size() * sizeof(wchar_t));
    const DWORD userBytes   = static_cast<DWORD>(username.size() * sizeof(wchar_t));
    const DWORD passBytes   = static_cast<DWORD>(password.size() * sizeof(wchar_t));

    // Include null terminators in the serialized buffer following SampleV2CredentialProvider conventions.
    const DWORD domainAlloc = domainBytes + static_cast<DWORD>(sizeof(wchar_t));
    const DWORD userAlloc   = userBytes + static_cast<DWORD>(sizeof(wchar_t));
    const DWORD passAlloc   = passBytes + static_cast<DWORD>(sizeof(wchar_t));

    const DWORD headerSize = static_cast<DWORD>(sizeof(KERB_INTERACTIVE_UNLOCK_LOGON));
    const DWORD totalSize = headerSize + domainAlloc + userAlloc + passAlloc;

    BYTE* raw = static_cast<BYTE*>(CoTaskMemAlloc(totalSize));
    if (!raw)
    {
        return E_OUTOFMEMORY;
    }
    ZeroMemory(raw, totalSize);

    auto* kiul = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(raw);
    kiul->Logon.MessageType =
        (cpus == CPUS_UNLOCK_WORKSTATION) ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;

    DWORD offset = headerSize;

    auto packString = [&](UNICODE_STRING& dest, const std::wstring& src, DWORD strBytes, DWORD allocBytes)
    {
        dest.Length = static_cast<USHORT>(strBytes);
        dest.MaximumLength = static_cast<USHORT>(allocBytes);
        // Self-relative byte offset from start of KERB_INTERACTIVE_UNLOCK_LOGON
        dest.Buffer = reinterpret_cast<PWSTR>(static_cast<ULONG_PTR>(offset));
        if (strBytes > 0)
        {
            CopyMemory(raw + offset, src.data(), strBytes);
        }
        offset += allocBytes;
    };

    packString(kiul->Logon.LogonDomainName, domain, domainBytes, domainAlloc);
    packString(kiul->Logon.UserName, username, userBytes, userAlloc);
    packString(kiul->Logon.Password, password, passBytes, passAlloc);

    *outBuffer = raw;
    *outSize = totalSize;
    return S_OK;
}
} // namespace

UnlockCredential::UnlockCredential(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    PCWSTR userSid,
    UnlockProvider* provider)
    : _cRef(1)
    , _cpus(cpus)
    , _createdTick(GetTickCount64())
    , _userSid(userSid ? userSid : L"")
    , _pProvider(provider)
    , _pCredProvCredentialEvents(nullptr)
    , _cancelIpc(false)
    , _forceImmediate(false)
    , _unlockAuthorized(false)
{
    DllAddRef();
    _fieldStrings[BFI_TILE_IMAGE]    = L"";
    _fieldStrings[BFI_TITLE]         = L"Mobile Biometric Unlock";
    _fieldStrings[BFI_STATUS_TEXT]   = L"Waiting for phone approval...";
    _fieldStrings[BFI_SUBMIT_BUTTON] = L"Unlock";
}

UnlockCredential::~UnlockCredential()
{
    _StopIpcTrigger();
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }
    DllRelease();
}

void UnlockCredential::DetachProvider()
{
    std::lock_guard<std::mutex> lock(_providerMutex);
    _pProvider = nullptr;
}

ULONG UnlockCredential::AddRef()
{
    return InterlockedIncrement(&_cRef);
}

ULONG UnlockCredential::Release()
{
    LONG cRef = InterlockedDecrement(&_cRef);
    if (!cRef)
    {
        delete this;
    }
    return cRef;
}

HRESULT UnlockCredential::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv)
    {
        return E_INVALIDARG;
    }

    if (IsEqualIID(riid, IID_IUnknown) ||
        IsEqualIID(riid, IID_ICredentialProviderCredential) ||
        IsEqualIID(riid, IID_ICredentialProviderCredential2) ||
        IsEqualIID(riid, __uuidof(ICredentialProviderCredential3)))
    {
        *ppv = static_cast<ICredentialProviderCredential3*>(this);
        AddRef();
        return S_OK;
    }

    *ppv = nullptr;
    return E_NOINTERFACE;
}

HRESULT UnlockCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
{
    std::lock_guard<std::mutex> lock(_stateMutex);
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }

    _pCredProvCredentialEvents = pcpce;
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->AddRef();
    }
    return S_OK;
}

HRESULT UnlockCredential::UnAdvise()
{
    _StopIpcTrigger();
    std::lock_guard<std::mutex> lock(_stateMutex);
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }
    return S_OK;
}

void UnlockCredential::_UpdateStatusText(const std::wstring& statusText)
{
    ICredentialProviderCredentialEvents* events = nullptr;
    {
        std::lock_guard<std::mutex> lock(_stateMutex);
        _fieldStrings[BFI_STATUS_TEXT] = statusText;
        if (!_cancelIpc.load())
        {
            events = _pCredProvCredentialEvents;
            if (events)
            {
                events->AddRef();
            }
        }
    }
    if (events)
    {
        events->SetFieldString(this, BFI_STATUS_TEXT, statusText.c_str());
        events->Release();
    }
}

void UnlockCredential::_StopIpcTrigger()
{
    _cancelIpc.store(true);
    _ipcClient.CancelActiveSocket();
    if (_ipcThread.joinable())
    {
        if (_ipcThread.get_id() == std::this_thread::get_id())
        {
            _ipcThread.detach();
        }
        else
        {
            _ipcThread.join();
        }
    }
}

void UnlockCredential::_StartIpcTriggerAsync(bool forceImmediate)
{
    // Only fire on interactive logon or workstation unlock when the tile is active.
    // Nothing is sent while the laptop sits idle on the lock wallpaper.
    if (_cpus != CPUS_UNLOCK_WORKSTATION && _cpus != CPUS_LOGON)
    {
        return;
    }

    _StopIpcTrigger();
    _cancelIpc.store(false);
    _forceImmediate.store(forceImmediate);
    _unlockAuthorized.store(false);

    const bool autoSelectedAtLock = !forceImmediate && ((GetTickCount64() - _createdTick) < 1500ULL);
    _UpdateStatusText(
        autoSelectedAtLock
            ? L"Screen locked — press a key to unlock with phone"
            : L"Sending approval prompt to phone...");

    // Hold a COM reference for the lifetime of the background IPC worker thread.
    AddRef();
    _ipcThread = std::thread([this]()
    {
        if (WaitForLockCurtainDismissed(_cancelIpc, _forceImmediate, _createdTick))
        {
            _UpdateStatusText(L"Sending approval prompt to phone...");

            _ipcClient.ConnectSendAndWait(
                _cancelIpc,
                [this](const std::wstring& statusText)
                {
                    _UpdateStatusText(statusText);
                },
                [this](const std::string& eventName)
                {
                    if (eventName == "UNLOCK_AUTHORIZED")
                    {
                        _unlockAuthorized.store(true);
                        _UpdateStatusText(L"Phone approved! Completing sign-in...");

                        UnlockProvider* provider = nullptr;
                        {
                            std::lock_guard<std::mutex> lock(_providerMutex);
                            provider = _pProvider;
                            if (provider)
                            {
                                provider->AddRef();
                            }
                        }

                        if (provider)
                        {
                            provider->NotifyCredentialAuthorized(this);
                            provider->Release();
                        }
                    }
                });
        }

        Release();
    });
}

HRESULT UnlockCredential::SetSelected(BOOL* pbAutoLogon)
{
    // If CredentialsChanged() re-selected this tile after phone authorization,
    // instruct LogonUI to immediately proceed with GetSerialization() (auto-logon).
    if (_unlockAuthorized.load())
    {
        if (pbAutoLogon)
        {
            *pbAutoLogon = TRUE;
        }
        return S_OK;
    }

    if (pbAutoLogon)
    {
        *pbAutoLogon = FALSE;
    }

    // Tile is now active on the sign-in / Enter PIN screen -> trigger phone prompt asynchronously.
    _StartIpcTriggerAsync();
    return S_OK;
}

HRESULT UnlockCredential::SetDeselected()
{
    _StopIpcTrigger();
    if (!_unlockAuthorized.load())
    {
        _UpdateStatusText(L"Waiting for phone approval...");
    }
    return S_OK;
}

HRESULT UnlockCredential::GetFieldState(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (!pcpfs || !pcpfis || dwFieldID >= BFI_NUM_FIELDS)
    {
        return E_INVALIDARG;
    }

    *pcpfs  = s_rgFieldStatePairs[dwFieldID].state;
    *pcpfis = s_rgFieldStatePairs[dwFieldID].interactiveState;
    return S_OK;
}

HRESULT UnlockCredential::GetStringValue(DWORD dwFieldID, PWSTR* ppwsz)
{
    if (!ppwsz || dwFieldID >= BFI_NUM_FIELDS)
    {
        return E_INVALIDARG;
    }

    std::wstring value;
    {
        std::lock_guard<std::mutex> lock(_stateMutex);
        value = _fieldStrings[dwFieldID];
    }
    return SHStrDupW(value.c_str(), ppwsz);
}

HRESULT UnlockCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
{
    if (!phbmp)
    {
        return E_INVALIDARG;
    }

    *phbmp = nullptr;
    if (dwFieldID != BFI_TILE_IMAGE)
    {
        return E_INVALIDARG;
    }

    *phbmp = CreateFingerprintBitmap();
    return (*phbmp != nullptr) ? S_OK : E_OUTOFMEMORY;
}

HRESULT UnlockCredential::GetCheckboxValue(DWORD, BOOL*, PWSTR*)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo)
{
    if (!pdwAdjacentTo || dwFieldID != BFI_SUBMIT_BUTTON)
    {
        return E_INVALIDARG;
    }
    *pdwAdjacentTo = BFI_STATUS_TEXT;
    return S_OK;
}

HRESULT UnlockCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::SetStringValue(DWORD, PCWSTR)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::SetCheckboxValue(DWORD, BOOL)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::SetComboBoxSelectedValue(DWORD, DWORD)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::CommandLinkClicked(DWORD)
{
    return E_NOTIMPL;
}

HRESULT UnlockCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs)
    {
        return E_INVALIDARG;
    }

    ZeroMemory(pcpcs, sizeof(*pcpcs));
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;

    if (ppwszOptionalStatusText)
    {
        *ppwszOptionalStatusText = nullptr;
    }
    if (pcpsiOptionalStatusIcon)
    {
        *pcpsiOptionalStatusIcon = CPSI_NONE;
    }

    // Consume authorization once; if not yet authorized, wake any pending curtain wait and keep waiting.
    if (!_unlockAuthorized.exchange(false))
    {
        _forceImmediate.store(true);
        if (ppwszOptionalStatusText)
        {
            std::wstring statusCopy;
            {
                std::lock_guard<std::mutex> lock(_stateMutex);
                statusCopy = _fieldStrings[BFI_STATUS_TEXT];
            }
            SHStrDupW(statusCopy.c_str(), ppwszOptionalStatusText);
        }
        return S_OK;
    }

    std::wstring domain;
    std::wstring username;
    std::wstring password;

    if (!LoadDpapiCredentials(kDefaultCredsPath, domain, username, password))
    {
        WipeWString(domain);
        WipeWString(username);
        WipeWString(password);

        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        if (ppwszOptionalStatusText)
        {
            SHStrDupW(L"Failed to decrypt local creds.dat", ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon)
        {
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
        return S_OK;
    }

    ULONG authPackage = 0;
    if (!RetrieveNegotiateAuthPackage(authPackage))
    {
        WipeWString(domain);
        WipeWString(username);
        WipeWString(password);

        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        if (ppwszOptionalStatusText)
        {
            SHStrDupW(L"Failed to resolve Negotiate auth package", ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon)
        {
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
        return S_OK;
    }

    BYTE* packedBuf = nullptr;
    DWORD packedSize = 0;
    HRESULT hr = PackKerbInteractiveUnlockLogon(
        _cpus,
        domain,
        username,
        password,
        &packedBuf,
        &packedSize);

    // Zero plaintext credentials immediately after packing into KERB_INTERACTIVE_UNLOCK_LOGON.
    WipeWString(password);
    WipeWString(username);
    WipeWString(domain);

    if (FAILED(hr) || !packedBuf || packedSize == 0)
    {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        if (ppwszOptionalStatusText)
        {
            SHStrDupW(L"Failed to pack Windows unlock credentials", ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon)
        {
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
        return hr;
    }

    pcpcs->ulAuthenticationPackage = authPackage;
    pcpcs->clsidCredentialProvider = CLSID_BiometricUnlockProvider;
    pcpcs->cbSerialization         = packedSize;
    pcpcs->rgbSerialization        = packedBuf;

    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

HRESULT UnlockCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS ntsSubstatus,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    _unlockAuthorized.store(false);

    if (ppwszOptionalStatusText)
    {
        *ppwszOptionalStatusText = nullptr;
        if (ntsStatus < 0)
        {
            SHStrDupW(L"Windows unlock failed — verify stored password in creds.dat", ppwszOptionalStatusText);
        }
    }
    if (pcpsiOptionalStatusIcon)
    {
        *pcpsiOptionalStatusIcon = (ntsStatus < 0) ? CPSI_ERROR : CPSI_NONE;
    }
    return S_OK;
}

HRESULT UnlockCredential::GetUserSid(PWSTR* ppwszSid)
{
    if (!ppwszSid)
    {
        return E_INVALIDARG;
    }

    *ppwszSid = nullptr;
    if (_userSid.empty())
    {
        return S_FALSE;
    }

    return SHStrDupW(_userSid.c_str(), ppwszSid);
}

HRESULT UnlockCredential::GetBitmapBufferValue(
    DWORD dwFieldID,
    DWORD* pImageBufferSize,
    BYTE** ppImageBuffer)
{
    if (!pImageBufferSize || !ppImageBuffer)
    {
        return E_INVALIDARG;
    }

    *pImageBufferSize = 0;
    *ppImageBuffer = nullptr;

    if (dwFieldID != BFI_TILE_IMAGE)
    {
        return E_NOTIMPL;
    }

    return CreateFingerprintBitmapBuffer(pImageBufferSize, ppImageBuffer);
}
