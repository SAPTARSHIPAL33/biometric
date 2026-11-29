#pragma once

#include <windows.h>
#include <credentialprovider.h>
#include <mutex>
#include <vector>

class UnlockCredential;

class UnlockProvider
    : public ICredentialProvider
    , public ICredentialProviderSetUserArray
{
public:
    UnlockProvider();

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

    // Called by UnlockCredential when UNLOCK_AUTHORIZED is received over IPC
    void NotifyCredentialAuthorized(UnlockCredential* cred);

private:
    virtual ~UnlockProvider();

    void _ReleaseEnumeratedCredentials();

    LONG _cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    std::mutex _eventsMutex;
    ICredentialProviderEvents* _pCredProvEvents;
    UINT_PTR _upAdviseContext;
    std::vector<UnlockCredential*> _credentials;
    DWORD _autoLogonIndex;
    bool _autoLogonPending;
};
