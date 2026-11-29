#include "UnlockCredential.h"
#include "common.h"

#include <shlwapi.h>
#include <strsafe.h>
#include <new>

UnlockCredential::UnlockCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, PCWSTR userSid)
    : _cRef(1)
    , _cpus(cpus)
    , _userSid(userSid ? userSid : L"")
    , _pCredProvCredentialEvents(nullptr)
    , _cancelIpc(false)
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
        IsEqualIID(riid, IID_ICredentialProviderCredential2))
    {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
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

void UnlockCredential::_StartIpcTriggerAsync()
{
    // Only fire on interactive logon or workstation unlock when the tile is active.
    // Nothing is sent while the laptop sits idle on the lock wallpaper.
    if (_cpus != CPUS_UNLOCK_WORKSTATION && _cpus != CPUS_LOGON)
    {
        return;
    }

    _StopIpcTrigger();
    _cancelIpc.store(false);
    _unlockAuthorized.store(false);

    _UpdateStatusText(L"Sending approval prompt to phone...");

    // Hold a COM reference for the lifetime of the background IPC worker thread.
    AddRef();
    _ipcThread = std::thread([this]()
    {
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
                    // Sub-Step 4.6 will trigger AutoLogon / KERB_INTERACTIVE_UNLOCK_LOGON here.
                }
            });

        Release();
    });
}

HRESULT UnlockCredential::SetSelected(BOOL* pbAutoLogon)
{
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
    _UpdateStatusText(L"Waiting for phone approval...");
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
    return (dwFieldID == BFI_TILE_IMAGE) ? E_NOTIMPL : E_INVALIDARG;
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
        std::wstring statusCopy;
        {
            std::lock_guard<std::mutex> lock(_stateMutex);
            statusCopy = _fieldStrings[BFI_STATUS_TEXT];
        }
        SHStrDupW(statusCopy.c_str(), ppwszOptionalStatusText);
    }
    if (pcpsiOptionalStatusIcon)
    {
        *pcpsiOptionalStatusIcon = CPSI_NONE;
    }

    // Sub-Step 4.6 will serialize KERB_INTERACTIVE_UNLOCK_LOGON from DPAPI creds.dat.
    return S_OK;
}

HRESULT UnlockCredential::ReportResult(
    NTSTATUS,
    NTSTATUS,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppwszOptionalStatusText)
    {
        *ppwszOptionalStatusText = nullptr;
    }
    if (pcpsiOptionalStatusIcon)
    {
        *pcpsiOptionalStatusIcon = CPSI_NONE;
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
