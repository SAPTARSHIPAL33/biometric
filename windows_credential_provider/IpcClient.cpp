#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "IpcClient.h"

#include <cctype>
#include <fstream>
#include <sstream>

namespace
{
std::string EscapeJsonString(const std::string& input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (char ch : input)
    {
        switch (ch)
        {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:   out += ch;     break;
        }
    }
    return out;
}

class WsaScope
{
public:
    WsaScope() : _ok(false)
    {
        WSADATA wsaData{};
        _ok = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);
    }

    ~WsaScope()
    {
        if (_ok)
        {
            WSACleanup();
        }
    }

    bool IsOk() const { return _ok; }

private:
    bool _ok;
};
} // namespace

IpcClient::IpcClient()
    : _activeSocket(static_cast<unsigned long long>(INVALID_SOCKET))
{
}

IpcClient::~IpcClient()
{
    CancelActiveSocket();
}

void IpcClient::CancelActiveSocket()
{
    SOCKET s = static_cast<SOCKET>(_activeSocket.exchange(static_cast<unsigned long long>(INVALID_SOCKET)));
    if (s != INVALID_SOCKET)
    {
        shutdown(s, SD_BOTH);
        closesocket(s);
    }
}

bool IpcClient::ExtractJsonString(const std::string& json, const char* key, std::string& outValue)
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

    std::string val;
    while (pos < json.size())
    {
        char ch = json[pos++];
        if (ch == '\\' && pos < json.size())
        {
            val.push_back(json[pos++]);
        }
        else if (ch == '"')
        {
            outValue = val;
            return true;
        }
        else
        {
            val.push_back(ch);
        }
    }
    return false;
}

bool IpcClient::ExtractJsonInt(const std::string& json, const char* key, int& outValue)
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

    if (pos >= json.size() || !std::isdigit(static_cast<unsigned char>(json[pos])))
    {
        return false;
    }

    int value = 0;
    while (pos < json.size() && std::isdigit(static_cast<unsigned char>(json[pos])))
    {
        value = value * 10 + (json[pos] - '0');
        ++pos;
    }
    outValue = value;
    return true;
}

IpcConfig IpcClient::LoadConfig(const wchar_t* configPath)
{
    IpcConfig cfg;
    if (!configPath)
    {
        return cfg;
    }

    HANDLE hFile = CreateFileW(
        configPath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        return cfg;
    }

    std::string content;
    char buf[1024];
    DWORD bytesRead = 0;
    while (ReadFile(hFile, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0)
    {
        content.append(buf, bytesRead);
    }
    CloseHandle(hFile);

    std::string host;
    if (ExtractJsonString(content, "host", host) && !host.empty())
    {
        cfg.host = host;
    }

    int port = 0;
    if (ExtractJsonInt(content, "port", port) && port > 0 && port <= 65535)
    {
        cfg.port = port;
    }

    std::string token;
    if (ExtractJsonString(content, "token", token) && !token.empty())
    {
        cfg.token = token;
        cfg.loaded = true;
    }

    return cfg;
}

bool IpcClient::ConnectSendAndWait(
    std::atomic<bool>& cancelFlag,
    const StatusCallback& onStatus,
    const EventCallback& onEvent)
{
    const IpcConfig cfg = LoadConfig();
    if (!cfg.loaded)
    {
        if (onStatus)
        {
            onStatus(L"Missing ipc_config.json in ProgramData");
        }
        return false;
    }

    WsaScope wsa;
    if (!wsa.IsOk())
    {
        if (onStatus)
        {
            onStatus(L"Winsock initialization failed");
        }
        return false;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
    {
        if (onStatus)
        {
            onStatus(L"Unable to create IPC socket");
        }
        return false;
    }

    DWORD timeoutMs = 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(cfg.port));
    if (inet_pton(AF_INET, cfg.host.c_str(), &addr.sin_addr) != 1)
    {
        closesocket(sock);
        if (onStatus)
        {
            onStatus(L"Invalid IPC loopback address");
        }
        return false;
    }

    if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR)
    {
        closesocket(sock);
        if (onStatus)
        {
            onStatus(L"Desktop unlock service is offline");
        }
        return false;
    }

    _activeSocket.store(static_cast<unsigned long long>(sock));

    const std::string payload =
        "{\"event\":\"SIGN_IN_ACTIVE\",\"token\":\"" + EscapeJsonString(cfg.token) + "\"}\n";

    int totalSent = 0;
    const int payloadLen = static_cast<int>(payload.size());
    while (totalSent < payloadLen)
    {
        int sent = send(sock, payload.data() + totalSent, payloadLen - totalSent, 0);
        if (sent <= 0)
        {
            CancelActiveSocket();
            if (onStatus)
            {
                onStatus(L"Failed to send phone prompt trigger");
            }
            return false;
        }
        totalSent += sent;
    }

    if (onStatus)
    {
        onStatus(L"Waiting for phone approval...");
    }

    std::string buffer;
    char recvBuf[1024];
    while (!cancelFlag.load())
    {
        int received = recv(sock, recvBuf, sizeof(recvBuf), 0);
        if (received > 0)
        {
            buffer.append(recvBuf, static_cast<size_t>(received));
            size_t nlPos = std::string::npos;
            while ((nlPos = buffer.find('\n')) != std::string::npos)
            {
                std::string line = buffer.substr(0, nlPos);
                buffer.erase(0, nlPos + 1);

                std::string evt;
                if (ExtractJsonString(line, "event", evt) && onEvent)
                {
                    onEvent(evt);
                    if (evt == "UNLOCK_AUTHORIZED")
                    {
                        CancelActiveSocket();
                        return true;
                    }
                }
            }
        }
        else if (received == 0)
        {
            break;
        }
        else
        {
            int err = WSAGetLastError();
            if (err == WSAETIMEDOUT)
            {
                continue;
            }
            break;
        }
    }

    CancelActiveSocket();
    return false;
}
