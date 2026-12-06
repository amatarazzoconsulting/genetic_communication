```cpp
#ifndef ASYNC_CIPHER_CHANNEL_HPP
#define ASYNC_CIPHER_CHANNEL_HPP

#include "genetic_cipher.hpp"
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <functional>
#include <chrono>
#include <sstream>
#include <atomic>
#include <vector>
#include <string>
#include <cstring>
#include <stdexcept>
#include <utility>

// ============================================================================
// Platform-Independent Socket Abstraction
// ============================================================================
namespace genetic_cipher {
namespace net {
namespace detail {

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET native_socket_t;
#define INVALID_NATIVE_SOCK INVALID_SOCKET
#define CLOSE_NATIVE_SOCK closesocket
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
typedef int native_socket_t;
#define INVALID_NATIVE_SOCK -1
#define CLOSE_NATIVE_SOCK close
#endif

class Socket {
    native_socket_t m_sock = INVALID_NATIVE_SOCK;
    
    static void init_platform() {
#ifdef _WIN32
        static bool initialized = false;
        if (!initialized) {
            WSADATA wsaData;
            WSAStartup(MAKEWORD(2, 2), &wsaData);
            initialized = true;
        }
#endif
    }

public:
    Socket() { init_platform(); }
    ~Socket() { close(); }
    
    Socket(Socket&& other) noexcept : m_sock(other.m_sock) { other.m_sock = INVALID_NATIVE_SOCK; }
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            close();
            m_sock = other.m_sock;
            other.m_sock = INVALID_NATIVE_SOCK;
        }
        return *this;
    }
    
    bool connect(const std::string& host, uint16_t port) {
        close();
        m_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (m_sock == INVALID_NATIVE_SOCK) return false;
        
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        
        if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0) {
            struct hostent* he = gethostbyname(host.c_str());
            if (!he) return false;
            std::memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);
        }
        
        return ::connect(m_sock, (struct sockaddr*)&addr, sizeof(addr)) == 0;
    }
    
    bool listen(uint16_t port) {
        close();
        m_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (m_sock == INVALID_NATIVE_SOCK) return false;
        
        int opt = 1;
        setsockopt(m_sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(port);
        
        if (bind(m_sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) return false;
        if (::listen(m_sock, 5) != 0) return false;
        return true;
    }
    
    bool accept(Socket& client_out) {
        struct sockaddr_in client_addr{};
        socklen_t len = sizeof(client_addr);
        native_socket_t client_sock = ::accept(m_sock, (struct sockaddr*)&client_addr, &len);
        if (client_sock == INVALID_NATIVE_SOCK) return false;
        
        client_out.close();
        client_out.m_sock = client_sock;
        return true;
    }
    
    bool send_all(const void* data, size_t len) {
        const char* ptr = static_cast<const char*>(data);
        while (len > 0) {
            int sent = ::send(m_sock, ptr, len, 0);
            if (sent <= 0) return false;
            ptr += sent;
            len -= sent;
        }
        return true;
    }
    
    bool recv_all(void* data, size_t len) {
        char* ptr = static_cast<char*>(data);
        while (len > 0) {
            int recvd = ::recv(m_sock, ptr, len, 0);
            if (recvd <= 0) return false;
            ptr += recvd;
            len -= recvd;
        }
        return true;
    }
    
    void close() {
        if (m_sock != INVALID_NATIVE_SOCK) {
            CLOSE_NATIVE_SOCK(m_sock);
            m_sock = INVALID_NATIVE_SOCK;
        }
    }
    
    bool is_valid() const { return m_sock != INVALID_NATIVE_SOCK; }
};

} // namespace detail

// ============================================================================
// Type Registry & Serialization Engine
// ============================================================================
template <typename T>
struct TypeRegistry {
    static uint32_t id() {
        static const uint32_t id = next_id()++;
        return id;
    }
private:
    static uint32_t& next_id() {
        static uint32_t counter = 1; // 0 is reserved
        return counter;
    }
};

class PacketBuilder {
    std::vector<uint8_t> m_buffer;
    
    void append_u32(uint32_t val) {
        m_buffer.insert(m_buffer.end(), reinterpret_cast<uint8_t*>(&val), reinterpret_cast<uint8_t*>(&val) + 4);
    }
    
public:
    template <typename T>
    PacketBuilder& operator<<(const T& val) {
        uint32_t type_id = TypeRegistry<T>::id();
        append_u32(type_id);
        
        std::ostringstream oss;
        oss << val;
        std::string str = oss.str();
        uint32_t len = static_cast<uint32_t>(str.size());
        append_u32(len);
        m_buffer.insert(m_buffer.end(), str.begin(), str.end());
        return *this;
    }
    
    std::vector<uint8_t> build() { return std::move(m_buffer); }
    void clear() { m_buffer.clear(); }
};

class PacketParser {
    const uint8_t* m_data;
    size_t m_size;
    size_t m_pos;
    
    uint32_t read_u32() {
        if (m_pos + 4 > m_size) throw std::runtime_error("Packet truncated");
        uint32_t val;
        std::memcpy(&val, m_data + m_pos, 4);
        m_pos += 4;
        return val;
    }
    
public:
    PacketParser(const std::vector<uint8_t>& data) 
        : m_data(data.data()), m_size(data.size()), m_pos(0) {}
        
    bool has_next() const { return m_pos + 8 <= m_size; }
    
    void read_next(uint32_t& type_id, std::string& out_str) {
        type_id = read_u32();
        uint32_t len = read_u32();
        if (m_pos + len > m_size) throw std::runtime_error("Packet data truncated");
        out_str.assign(reinterpret_cast<const char*>(m_data + m_pos), len);
        m_pos += len;
    }
};

// ============================================================================
// Async Cipher Channel API
// ============================================================================
struct flush_t {};
constexpr flush_t flush_msg{};

template <typename CipherType>
class AsyncCipherChannel {
public:
    using OnSignalCallback = std::function<void()>;
    using OnDecryptPhaseCallback = std::function<void(const std::vector<uint8_t>&)>;
    using OnDataCallback = std::function<void(uint32_t type_id, const std::string& data)>;

private:
    CipherType m_cipher;
    detail::Socket m_socket;
    
    PacketBuilder m_builder;
    
    std::thread m_recv_thread;
    std::atomic<bool> m_running{false};
    
    std::mutex m_queue_mutex;
    std::condition_variable m_queue_cv;
    std::queue<std::pair<uint32_t, std::string>> m_recv_queue;
    
    OnSignalCallback m_on_signal;
    OnDecryptPhaseCallback m_on_decrypt_phase;
    OnDataCallback m_on_data;
    
    std::chrono::milliseconds m_timeout{std::chrono::milliseconds::max()};

    void recv_loop() {
        while (m_running) {
            uint32_t msg_len = 0;
            if (!m_socket.recv_all(&msg_len, 4)) break;
            
            std::vector<uint8_t> encrypted_payload(msg_len);
            if (msg_len > 0 && !m_socket.recv_all(encrypted_payload.data(), msg_len)) break;
            
            if (m_on_signal) m_on_signal();
            
            std::vector<uint8_t> decrypted_payload;
            try {
                genetic_cipher::container_t enc_cont;
                enc_cont.append_bytes(encrypted_payload.data(), encrypted_payload.size());
                genetic_cipher::container_t dec_cont = m_cipher.decrypt(enc_cont);
                decrypted_payload = dec_cont.to_bytes();
            } catch (...) {
                continue; // Drop malformed/undecryptable packets
            }
            
            if (m_on_decrypt_phase) m_on_decrypt_phase(decrypted_payload);
            
            PacketParser parser(decrypted_payload);
            while (parser.has_next()) {
                uint32_t type_id;
                std::string data;
                try {
                    parser.read_next(type_id, data);
                    if (m_on_data) m_on_data(type_id, data);
                    
                    std::lock_guard<std::mutex> lock(m_queue_mutex);
                    m_recv_queue.push({type_id, data});
                    m_queue_cv.notify_one();
                } catch (...) {
                    break;
                }
            }
        }
    }

public:
    AsyncCipherChannel(const CipherType& cipher) : m_cipher(cipher) {}
    ~AsyncCipherChannel() { stop(); }
    
    void set_on_signal(OnSignalCallback cb) { m_on_signal = std::move(cb); }
    void set_on_decrypt_phase(OnDecryptPhaseCallback cb) { m_on_decrypt_phase = std::move(cb); }
    void set_on_data(OnDataCallback cb) { m_on_data = std::move(cb); }
    void set_timeout(std::chrono::milliseconds ms) { m_timeout = ms; }
    
    void connect(const std::string& host, uint16_t port) {
        if (!m_socket.connect(host, port)) throw std::runtime_error("Connection failed");
        start_recv_thread();
    }
    
    void listen_and_accept(uint16_t port) {
        if (!m_socket.listen(port)) throw std::runtime_error("Listen failed");
        detail::Socket client;
        if (!m_socket.accept(client)) throw std::runtime_error("Accept failed");
        m_socket = std::move(client);
        start_recv_thread();
    }
    
    void start_recv_thread() {
        m_running = true;
        m_recv_thread = std::thread([this] { recv_loop(); });
    }
    
    template <typename T>
    AsyncCipherChannel& operator<<(const T& val) {
        m_builder << val;
        return *this;
    }
    
    AsyncCipherChannel& operator<<(flush_t) {
        flush();
        return *this;
    }
    
    void flush() {
        auto payload = m_builder.build();
        m_builder.clear();
        
        genetic_cipher::container_t plain_cont;
        plain_cont.append_bytes(payload.data(), payload.size());
        genetic_cipher::container_t enc_cont = m_cipher.encrypt(plain_cont);
        auto enc_bytes = enc_cont.to_bytes();
        
        uint32_t msg_len = static_cast<uint32_t>(enc_bytes.size());
        std::vector<uint8_t> frame(4 + msg_len);
        std::memcpy(frame.data(), &msg_len, 4);
        if (msg_len > 0) std::memcpy(frame.data() + 4, enc_bytes.data(), msg_len);
        
        if (!m_socket.send_all(frame.data(), frame.size())) {
            throw std::runtime_error("Send failed");
        }
    }
    
    bool wait() {
        std::unique_lock<std::mutex> lock(m_queue_mutex);
        return m_queue_cv.wait_for(lock, m_timeout, [this] { return !m_recv_queue.empty(); });
    }
    
    bool pop(uint32_t& type_id, std::string& data) {
        std::lock_guard<std::mutex> lock(m_queue_mutex);
        if (m_recv_queue.empty()) return false;
        auto front = m_recv_queue.front();
        m_recv_queue.pop();
        type_id = front.first;
        data = front.second;
        return true;
    }
    
    void stop() {
        m_running = false;
        if (m_socket.is_valid()) m_socket.close();
        if (m_recv_thread.joinable()) m_recv_thread.join();
    }
};

} // namespace net
} // namespace genetic_cipher

#endif // ASYNC_CIPHER_CHANNEL_HPP
```
