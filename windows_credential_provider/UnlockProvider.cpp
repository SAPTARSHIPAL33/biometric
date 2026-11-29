#include "UnlockProvider.h"
#include "UnlockCredential.h"
#include "common.h"

#include <shlwapi.h>
#include <new>

// Field descriptors shown on our standalone credential tile
const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[BFI_NUM_FIELDS] =
{
    { BFI_TILE_IMAGE,    CPFT_TILE_IMAGE,    const_cast<LPWSTR>(L"Icon"),                  { 0 } },
    { BFI_TITLE,         CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"Mobile Biometric Unlock"), { 0 } },
    { BFI_STATUS_TEXT,   CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"Status"),                { 0 } },
    { BFI_SUBMIT_BUTTON, CPFT_SUBMIT_BUTTON, const_cast<LPWSTR>(L"Unlock"),                { 0 } },
};

const FIELD_STATE_PAIR s_rgFieldStatePairs[BFI_NUM_FIELDS] =
{
    { CPFS_DISPLAY_IN_BOTH,          CPFIS_NONE    }, // BFI_TILE_IMAGE
    { CPFS_DISPLAY_IN_BOTH,          CPFIS_NONE    }, // BFI_TITLE
    { CPFS_DISPLAY_IN_BOTH,          CPFIS_NONE    }, // BFI_STATUS_TEXT
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED }, // BFI_SUBMIT_BUTTON
};

UnlockProvider::UnlockProvider()
    : _cRef(1)
    , _cpus(CPUS_INVALID)
    , _pCredProvEvents(nullptr)
    , _upAdviseContext(0)
{
    DllAddRef();
}

UnlockProvider::~UnlockProvider()
{
    _ReleaseEnumeratedCredentials();
    if (_pCredProvEvents)
    {
        _pCredProvEvents->Release();
        _pCredProvEvents = nullptr;
    }
    DllRelease();
}

void UnlockProvider::_ReleaseEnumeratedCredentials()
{
    for (UnlockCredential* cred : _credentials)
    {
        if (cred)
        {
            cred->Release();
        }
    }
    _credentials.clear();
}

ULONG UnlockProvider::AddRef()
{
    return InterlockedIncrement(&_cRef);
}

ULONG UnlockProvider::Release()
{
    LONG cRef = InterlockedDecrement(&_cRef);
    if (!cRef)
    {
        delete this;
    }
    return cRef;
}

HRESULT UnlockProvider::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv)
    {
        return E_INVALIDARG;
    }

    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICredentialProvider))
    {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }

    if (IsEqualIID(riid, IID_ICredentialProviderSetUserArray))
    {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        AddRef();
        return S_OK;
    }

    *ppv = nullptr;
    return E_NOINTERFACE;
}

HRESULT UnlockProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
{
    // Standalone provider for Logon and Unlock Workstation only.
    // Never wraps or hides Windows' built-in PIN / Password providers.
    switch (cpus)
    {
    case CPUS_LOGON:
    case CPUS_UNLOCK_WORKSTATION:
        _cpus = cpus;
        return S_OK;
    default:
        return E_NOTIMPL;
    }
}

HRESULT UnlockProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;
}

HRESULT UnlockProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext)
{
    if (_pCredProvEvents)
    {
        _pCredProvEvents->Release();
        _pCredProvEvents = nullptr;
    }

    _pCredProvEvents = pcpe;
    _upAdviseContext = upAdviseContext;
    if (_pCredProvEvents)
    {
        _pCredProvEvents->AddRef();
    }
    return S_OK;
}

HRESULT UnlockProvider::UnAdvise()
{
    if (_pCredProvEvents)
    {
        _pCredProvEvents->Release();
        _pCredProvEvents = nullptr;
    }
    _upAdviseContext = 0;
    return S_OK;
}

HRESULT UnlockProvider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    if (!pdwCount)
    {
        return E_INVALIDARG;
    }
    *pdwCount = BFI_NUM_FIELDS;
    return S_OK;
}

HRESULT UnlockProvider::GetFieldDescriptorAt(
    DWORD dwIndex,
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    if (!ppcpfd || dwIndex >= BFI_NUM_FIELDS)
    {
        return E_INVALIDARG;
    }

    auto* pDesc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
        CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR))
    );
    if (!pDesc)
    {
        return E_OUTOFMEMORY;
    }

    const auto& src = s_rgCredProvFieldDescriptors[dwIndex];
    pDesc->dwFieldID    = src.dwFieldID;
    pDesc->cpft         = src.cpft;
    pDesc->guidFieldType = src.guidFieldType;
    pDesc->pszLabel     = nullptr;

    HRESULT hr = SHStrDupW(src.pszLabel, &pDesc->pszLabel);
    if (FAILED(hr))
    {
        CoTaskMemFree(pDesc);
        return hr;
    }

    *ppcpfd = pDesc;
    return S_OK;
}

HRESULT UnlockProvider::SetUserArray(ICredentialProviderUserArray* users)
{
    _ReleaseEnumeratedCredentials();

    if (!users)
    {
        return E_INVALIDARG;
    }

    DWORD count = 0;
    HRESULT hr = users->GetCount(&count);
    if (FAILED(hr))
    {
        return hr;
    }

    for (DWORD i = 0; i < count; ++i)
    {
        ICredentialProviderUser* pUser = nullptr;
        if (SUCCEEDED(users->GetAt(i, &pUser)) && pUser)
        {
            PWSTR sid = nullptr;
            if (SUCCEEDED(pUser->GetSid(&sid)))
            {
                auto* cred = new (std::nothrow) UnlockCredential(_cpus, sid);
                if (cred)
                {
                    _credentials.push_back(cred);
                }
                if (sid)
                {
                    CoTaskMemFree(sid);
                }
            }
            pUser->Release();
        }
    }

    return S_OK;
}

HRESULT UnlockProvider::GetCredentialCount(
    DWORD* pdwCount,
    DWORD* pdwDefault,
    BOOL* pbAutoLogonWithDefault)
{
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault)
    {
        return E_INVALIDARG;
    }

    *pdwCount = static_cast<DWORD>(_credentials.size());
    *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = FALSE;
    return S_OK;
}

HRESULT UnlockProvider::GetCredentialAt(
    DWORD dwIndex,
    ICredentialProviderCredential** ppcpc)
{
    if (!ppcpc || dwIndex >= _credentials.size())
    {
        return E_INVALIDARG;
    }

    return _credentials[dwIndex]->QueryInterface(IID_PPV_ARGS(ppcpc));
}
