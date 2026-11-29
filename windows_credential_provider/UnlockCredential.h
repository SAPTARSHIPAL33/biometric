#pragma once

#include <windows.h>
#include <credentialprovider.h>
#include <atomic>
#include <mutex>
#include <string>
#include <thread>

#include "IpcClient.h"

class UnlockProvider;

// Undocumented Windows 10/11 Credential Provider interface for alpha-capable tile image buffers
MIDL_INTERFACE("64a5010e-4363-41f8-9738-19045c20dabc")
ICredentialProviderCredential3 : public ICredentialProviderCredential2
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetBitmapBufferValue(
        DWORD dwFieldID,
        DWORD* pImageBufferSize,
        BYTE** ppImageBuffer) = 0;
};

class UnlockCredential : public ICredentialProviderCredential3
{
public:
    explicit UnlockCredential(
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        PCWSTR userSid = nullptr,
        UnlockProvider* provider = nullptr);

    void DetachProvider();

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override;
    IFACEMETHODIMP SetDeselected() override;
    IFACEMETHODIMP GetFieldState(
        DWORD dwFieldID,
        CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) override;
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override;
    IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, PWSTR* ppwszLabel) override;
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
    IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) override;
    IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, PWSTR* ppwszItem) override;
    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, PCWSTR pwz) override;
    IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) override;
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) override;
    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override;
    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
    IFACEMETHODIMP ReportResult(
        NTSTATUS ntsStatus,
        NTSTATUS ntsSubstatus,
        PWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(PWSTR* ppwszSid) override;

    // ICredentialProviderCredential3
    IFACEMETHODIMP GetBitmapBufferValue(
        DWORD dwFieldID,
        DWORD* pImageBufferSize,
        BYTE** ppImageBuffer) override;

private:
    virtual ~UnlockCredential();

    void _StartIpcTriggerAsync(bool forceImmediate = false);
    void _StopIpcTrigger();
    void _UpdateStatusText(const std::wstring& statusText);

    LONG _cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    ULONGLONG _createdTick;
    std::wstring _userSid;
    std::wstring _fieldStrings[4];
    std::mutex _stateMutex;
    std::mutex _providerMutex;
    UnlockProvider* _pProvider;
    ICredentialProviderCredentialEvents* _pCredProvCredentialEvents;

    IpcClient _ipcClient;
    std::thread _ipcThread;
    std::atomic<bool> _cancelIpc;
    std::atomic<bool> _forceImmediate;
    std::atomic<bool> _unlockAuthorized;
};
