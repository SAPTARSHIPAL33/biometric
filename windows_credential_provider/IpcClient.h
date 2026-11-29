#pragma once

#include <atomic>
#include <functional>
#include <string>

struct IpcConfig
{
    std::string host = "127.0.0.1";
    int port = 55555;
    std::string token;
    bool loaded = false;
};

/**
 * Lightweight Winsock2 TCP client for communicating with desktop_client/os_unlocker.py
 * on 127.0.0.1:<port> using newline-delimited JSON.
 */
class IpcClient
{
public:
    using EventCallback = std::function<void(const std::string& eventName)>;
    using StatusCallback = std::function<void(const std::wstring& statusText)>;

    IpcClient();
    ~IpcClient();

    // Reads C:\ProgramData\BiometricUnlock\ipc_config.json (never hardcoded in source).
    static IpcConfig LoadConfig(
        const wchar_t* configPath = L"C:\\ProgramData\\BiometricUnlock\\ipc_config.json");

    // Non-blocking / worker-thread entry point:
    // Connects to 127.0.0.1:<port>, sends {"event":"SIGN_IN_ACTIVE","token":"..."},
    // then waits for {"event":"UNLOCK_AUTHORIZED"} until cancelled or disconnected.
    bool ConnectSendAndWait(
        std::atomic<bool>& cancelFlag,
        const StatusCallback& onStatus = nullptr,
        const EventCallback& onEvent = nullptr);

    void CancelActiveSocket();

private:
    static bool ExtractJsonString(const std::string& json, const char* key, std::string& outValue);
    static bool ExtractJsonInt(const std::string& json, const char* key, int& outValue);

    std::atomic<unsigned long long> _activeSocket;
};
