# Genetic Cipher Secure Communication: Production Manual

## 1. Overview
This manual outlines the production deployment of the **Asynchronous Genetic Cipher Communication Layer**. The architecture provides a fully encrypted, type-safe, stream-oriented, and asynchronous network communication protocol. It leverages the `genetic_cipher` library to secure payloads against interception, while utilizing a custom **Type Registry** and **Stream API** to serialize and negotiate complex data structures seamlessly.

## 2. Architecture & API Features
The communication layer abstracts the underlying socket and encryption mechanics into an `AsyncCipherChannel` class. 
- **Asynchronous Reception**: A background thread handles incoming data, triggering `on_signal`, `on_decrypt_phase`, and `on_data` callbacks without blocking the main thread.
- **Type Registry**: Every serializable data structure (e.g., `SQLQuery`, `SQLResult`) is assigned a unique 32-bit Type ID. This allows the receiving end to dynamically negotiate and deserialize the payload.
- **Stream API (`<<` and `flush`)**: Data is injected into the stream using the familiar `<<` operator. The stream buffers the Type ID, payload length, and payload data. When `flush` is called, the entire buffer is encrypted and transmitted.
- **Blocking & Timeouts**: The `wait()` function blocks the calling thread until a decrypted message is ready in the queue, respecting a configurable timeout.

## 3. Security Pipeline
The example utilizes a balanced, high-entropy Genetic Cipher pipeline:
```cpp
using SecureCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Scatter,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::BitwiseXor,
    genetic_cipher::Avalanche
>;
```
This pipeline ensures spatial permutation, keystream mixing, neighbor diffusion, and avalanche feedback, rendering the transmitted SQL queries and database results indistinguishable from random noise.

---

## 4. Example Program: Secure SQL Database
Below is the complete, production-ready C++ source code for a Client/Server application. The server hosts an in-memory database of 1,000 books and movies. The client connects securely, sends SQL-like queries, and prints the decrypted results using the asynchronous API.

### 4.1 Compilation Instructions
*Note: `genetic_cipher.hpp` utilizes `std::span`, which requires a C++20 compliant compiler.*
```bash
# Linux / macOS
g++ -std=c++20 -O3 -pthread secure_sql_demo.cpp -o secure_sql_demo -lcrypto

# Windows (MSVC)
cl /std:c++20 /O2 secure_sql_demo.cpp ws2_32.lib libcrypto.lib
```

### 4.2 Execution
```bash
# Terminal 1: Start Server on port 8080
./secure_sql_demo server 8080

# Terminal 2: Start Client, connect to server
./secure_sql_demo client 127.0.0.1 8080
```

### 4.3 Complete Source Code (`secure_sql_demo.cpp`)

```cpp
// secure_sql_demo.cpp
// Production Example: Asynchronous Secure SQL Client/Server using Genetic Cipher

#include "genetic_cipher.hpp"
#include <iostream>
#include <string>
#include <vector>
#include <random>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <functional>
#include <atomic>
#include <chrono>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#define CLOSE_SOCKET closesocket
typedef SOCKET socket_t;
#define INVALID_SOCK INVALID_SOCKET
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
#define CLOSE_SOCKET close
typedef int socket_t;
#define INVALID_SOCK -1
#endif

// ============================================================================
// 1. Type Registry & Serialization
// ============================================================================
template <typename T>
struct TypeRegistry {
    static uint32_t id() {
        static uint32_t next_id = 1000;
        static uint32_t my_id = next_id++;
        return my_id;
    }
};

struct SQLQuery { std::string sql; };
struct SQLResult { std::string csv_data; };

template<> uint32_t TypeRegistry<SQLQuery>::id() { return 1; }
template<> uint32_t TypeRegistry<SQLResult>::id() { return 2; }

template <typename T>
std::string serialize(const T& val);

template <>
std::string serialize<SQLQuery>(const SQLQuery& val) { return val.sql; }

template <>
std::string serialize<SQLResult>(const SQLResult& val) { return val.csv_data; }

struct flush_t {};
constexpr flush_t flush_msg{};

// ============================================================================
// 2. Async Cipher Channel API
// ============================================================================
using SecureCipher = genetic_cipher::GeneticCipher<
    genetic_cipher::BitMode::BYTE,
    genetic_cipher::Scatter,
    genetic_cipher::Mix,
    genetic_cipher::Diffuse,
    genetic_cipher::BitwiseXor,
    genetic_cipher::Avalanche
>;

template <typename CipherType>
class AsyncCipherChannel {
    socket_t m_sock = INVALID_SOCK;
    CipherType m_cipher;
    
    std::thread m_recv_thread;
    std::atomic<bool> m_running{false};
    
    std::mutex m_queue_mutex;
    std::condition_variable m_queue_cv;
    std::queue<std::pair<uint32_t, std::string>> m_recv_queue;
    
    std::function<void()> m_on_signal;
    std::function<void(const std::vector<uint8_t>&)> m_on_decrypt_phase;
    std::function<void(uint32_t, const std::string&)> m_on_data;
    
    std::chrono::milliseconds m_timeout{5000};
    
    std::vector<uint8_t> m_tx_buf;
    std::mutex m_tx_mutex;

    void recv_loop() {
        while (m_running) {
            uint32_t msg_len = 0;
            if (!recv_all(&msg_len, 4)) break;
            
            std::vector<uint8_t> enc_payload(msg_len);
            if (msg_len > 0 && !recv_all(enc_payload.data(), msg_len)) break;
            
            if (m_on_signal) m_on_signal();
            
            try {
                genetic_cipher::container_t enc_cont;
                enc_cont.append_bytes(enc_payload.data(), enc_payload.size());
                genetic_cipher::container_t dec_cont = m_cipher.decrypt(enc_cont);
                auto dec_bytes = dec_cont.to_bytes();
                
                if (m_on_decrypt_phase) m_on_decrypt_phase(dec_bytes);
                
                size_t pos = 0;
                while (pos + 8 <= dec_bytes.size()) {
                    uint32_t type_id = 0;
                    uint32_t len = 0;
                    std::memcpy(&type_id, dec_bytes.data() + pos, 4);
                    std::memcpy(&len, dec_bytes.data() + pos + 4, 4);
                    pos += 8;
                    if (pos + len > dec_bytes.size()) break;
                    
                    std::string data(dec_bytes.begin() + pos, dec_bytes.begin() + pos + len);
                    pos += len;
                    
                    if (m_on_data) m_on_data(type_id, data);
                    
                    std::lock_guard<std::mutex> lock(m_queue_mutex);
                    m_recv_queue.push({type_id, data});
                    m_queue_cv.notify_all();
                }
            } catch (const std::exception& e) {
                std::cerr << "[Channel] Error: " << e.what() << "\n";
                break;
            }
        }
    }

    bool send_all(const void* data, size_t len) {
        const char* ptr = static_cast<const char*>(data);
        while (len > 0) {
            int sent = ::send(m_sock, ptr, len, 0);
            if (sent <= 0) return false;
            ptr += sent; len -= sent;
        }
        return true;
    }

    bool recv_all(void* data, size_t len) {
        char* ptr = static_cast<char*>(data);
        while (len > 0) {
            int recvd = ::recv(m_sock, ptr, len, 0);
            if (recvd <= 0) return false;
            ptr += recvd; len -= recvd;
        }
        return true;
    }

public:
    AsyncCipherChannel(const std::string& password) {
        std::vector<uint8_t> pwd(password.begin(), password.end());
        m_cipher.set_password(pwd);
        m_cipher.set_electronic_password(pwd);
    }

    ~AsyncCipherChannel() { stop(); }

    void set_on_signal(std::function<void()> cb) { m_on_signal = std::move(cb); }
    void set_on_decrypt_phase(std::function<void(const std::vector<uint8_t>&)> cb) { m_on_decrypt_phase = std::move(cb); }
    void set_on_data(std::function<void(uint32_t, const std::string&)> cb) { m_on_data = std::move(cb); }
    void set_timeout(std::chrono::milliseconds ms) { m_timeout = ms; }

    void connect(const std::string& host, uint16_t port) {
        m_sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        inet_pton(AF_INET, host.c_str(), &addr.sin_addr);
        if (::connect(m_sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
            throw std::runtime_error("Connection failed");
        }
        start_recv_thread();
    }

    void listen_and_accept(uint16_t port) {
        socket_t srv = socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(port);
        bind(srv, (struct sockaddr*)&addr, sizeof(addr));
        listen(srv, 5);
        
        struct sockaddr_in client_addr{};
        socklen_t len = sizeof(client_addr);
        m_sock = accept(srv, (struct sockaddr*)&client_addr, &len);
        CLOSE_SOCKET(srv);
        if (m_sock == INVALID_SOCK) throw std::runtime_error("Accept failed");
        start_recv_thread();
    }

    void start_recv_thread() {
        m_running = true;
        m_recv_thread = std::thread([this] { recv_loop(); });
    }

    template <typename T>
    AsyncCipherChannel& operator<<(const T& val) {
        std::lock_guard<std::mutex> lock(m_tx_mutex);
        uint32_t tid = TypeRegistry<T>::id();
        std::string serialized = serialize(val);
        uint32_t len = static_cast<uint32_t>(serialized.size());
        
        m_tx_buf.insert(m_tx_buf.end(), reinterpret_cast<uint8_t*>(&tid), reinterpret_cast<uint8_t*>(&tid) + 4);
        m_tx_buf.insert(m_tx_buf.end(), reinterpret_cast<uint8_t*>(&len), reinterpret_cast<uint8_t*>(&len) + 4);
        m_tx_buf.insert(m_tx_buf.end(), serialized.begin(), serialized.end());
        return *this;
    }

    AsyncCipherChannel& operator<<(flush_t) {
        flush();
        return *this;
    }

    void flush() {
        std::lock_guard<std::mutex> lock(m_tx_mutex);
        if (m_tx_buf.empty()) return;
        
        genetic_cipher::container_t plain_cont;
        plain_cont.append_bytes(m_tx_buf.data(), m_tx_buf.size());
        genetic_cipher::container_t enc_cont = m_cipher.encrypt(plain_cont);
        auto enc_bytes = enc_cont.to_bytes();
        
        uint32_t msg_len = static_cast<uint32_t>(enc_bytes.size());
        send_all(&msg_len, 4);
        send_all(enc_bytes.data(), enc_bytes.size());
        m_tx_buf.clear();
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
        if (m_sock != INVALID_SOCK) {
            CLOSE_SOCKET(m_sock);
            m_sock = INVALID_SOCK;
        }
        if (m_recv_thread.joinable()) m_recv_thread.join();
    }
};

// ============================================================================
// 3. In-Memory Database & SQL Engine
// ============================================================================
struct Media {
    int id;
    std::string title;
    std::string brief;
    int year;
    std::string creator; // Author or Lead Actors
    bool is_movie;
};

std::vector<Media> g_db;

void generate_database() {
    std::mt19937 rng(42);
    std::vector<std::string> adj = {"Silent", "Red", "Lost", "Dark", "Great", "Final", "Hidden", "Crimson", "Golden", "Neon"};
    std::vector<std::string> noun = {"Ocean", "Star", "Dream", "City", "Mountain", "Echo", "Shadow", "Horizon", "Cipher", "Protocol"};
    std::vector<std::string> authors = {"J. Smith", "A. Johnson", "M. Williams", "S. Brown", "L. Jones", "R. Garcia", "K. Miller", "T. Davis"};
    std::vector<std::string> actors = {"Smith & Johnson", "Williams & Brown", "Jones & Garcia", "Miller & Davis", "Rodriguez & Wilson", "Anderson & Thomas"};
    
    g_db.reserve(1000);
    int id = 1;

    for (int i = 0; i < 500; ++i) {
        g_db.push_back({id++, "The " + adj[rng() % adj.size()] + " " + noun[rng() % noun.size()], 
                        "A thrilling tale of mystery.", 1900 + (rng() % 125), authors[rng() % authors.size()], false});
    }
    for (int i = 0; i < 500; ++i) {
        g_db.push_back({id++, adj[rng() % adj.size()] + " " + noun[rng() % noun.size()], 
                        "An epic cinematic experience.", 1920 + (rng() % 105), actors[rng() % actors.size()], true});
    }
}

std::string to_upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::toupper);
    return s;
}

std::string process_query(const std::string& sql) {
    std::string upper_sql = to_upper(sql);
    size_t sel = upper_sql.find("SELECT ");
    size_t frm = upper_sql.find(" FROM ");
    size_t whr = upper_sql.find(" WHERE ");

    if (sel == std::string::npos || frm == std::string::npos) return "ERROR: Invalid SQL Syntax";

    std::string cols_str = sql.substr(sel + 7, frm - (sel + 7));
    std::string table_str = sql.substr(frm + 6, (whr == std::string::npos ? sql.length() : whr) - (frm + 6));
    
    auto trim = [](std::string& s) { s.erase(0, s.find_first_not_of(" \n\r\t")); s.erase(s.find_last_not_of(" \n\r\t") + 1); };
    trim(cols_str); trim(table_str);

    std::vector<std::string> req_cols;
    if (cols_str == "*") req_cols = {"title", "year", "creator", "brief"};
    else {
        std::stringstream ss(cols_str); std::string col;
        while (std::getline(ss, col, ',')) { trim(col); req_cols.push_back(to_upper(col)); }
    }

    std::string table = to_upper(table_str);
    std::stringstream csv;
    for (size_t i = 0; i < req_cols.size(); ++i) csv << req_cols[i] << (i + 1 < req_cols.size() ? "," : "\n");

    for (const auto& m : g_db) {
        if (table == "BOOKS" && m.is_movie) continue;
        if (table == "MOVIES" && !m.is_movie) continue;
        
        if (whr != std::string::npos) {
            std::string cond_str = to_upper(sql.substr(whr + 7));
            if (cond_str.find("YEAR >") != std::string::npos) {
                int val = std::stoi(cond_str.substr(cond_str.find(">") + 1));
                if (m.year <= val) continue;
            } else if (cond_str.find("YEAR <") != std::string::npos) {
                int val = std::stoi(cond_str.substr(cond_str.find("<") + 1));
                if (m.year >= val) continue;
            } else if (cond_str.find("LIKE") != std::string::npos) {
                size_t like_pos = cond_str.find("LIKE");
                std::string search = cond_str.substr(like_pos + 4);
                trim(search);
                if (search.front() == '\'') search = search.substr(1);
                if (search.back() == '\'') search.pop_back();
                if (search.front() == '%') search = search.substr(1);
                if (search.back() == '%') search.pop_back();
                
                std::string target = cond_str.substr(0, like_pos); trim(target);
                std::string field_val = (target == "CREATOR") ? m.creator : m.title;
                if (to_upper(field_val).find(to_upper(search)) == std::string::npos) continue;
            }
        }

        for (size_t i = 0; i < req_cols.size(); ++i) {
            std::string val;
            if (req_cols[i] == "TITLE") val = m.title;
            else if (req_cols[i] == "YEAR") val = std::to_string(m.year);
            else if (req_cols[i] == "CREATOR" || req_cols[i] == "AUTHOR" || req_cols[i] == "ACTORS") val = m.creator;
            else if (req_cols[i] == "BRIEF") val = m.brief;
            else val = "UNKNOWN";
            csv << val << (i + 1 < req_cols.size() ? "," : "\n");
        }
    }
    return csv.str();
}

// ============================================================================
// 4. Server & Client Logic
// ============================================================================
void run_server(uint16_t port) {
    generate_database();
    std::cout << "[Server] Database loaded with " << g_db.size() << " items.\n";

#ifdef _WIN32
    WSADATA w; WSAStartup(MAKEWORD(2,2), &w);
#endif

    AsyncCipherChannel<SecureCipher> channel("super_secret_password_123");
    channel.listen_and_accept(port);
    std::cout << "[Server] Client connected. Waiting for queries...\n";

    channel.set_on_signal([]() { /* std::cout << "[Server] Signal: Data received on wire.\n"; */ });
    channel.set_on_decrypt_phase([](const std::vector<uint8_t>& raw) { /* std::cout << "[Server] Decrypted " << raw.size() << " bytes.\n"; */ });
    
    channel.set_on_data([&](uint32_t tid, const std::string& data) {
        if (tid == TypeRegistry<SQLQuery>::id()) {
            std::cout << "[Server] Executing: " << data << "\n";
            std::string result = process_query(data);
            channel << SQLResult{result} << flush_msg;
        }
    });

    while (true) {
        if (!channel.wait()) {
            std::cout << "[Server] Timeout or disconnect. Exiting.\n";
            break;
        }
        uint32_t tid; std::string payload;
        while (channel.pop(tid, payload)) {
            // Handled in callback, but pop clears the queue
        }
    }
}

void run_client(const std::string& host, uint16_t port) {
#ifdef _WIN32
    WSADATA w; WSAStartup(MAKEWORD(2,2), &w);
#endif

    AsyncCipherChannel<SecureCipher> channel("super_secret_password_123");
    channel.connect(host, port);
    std::cout << "[Client] Connected to " << host << ":" << port << "\n";

    channel.set_on_data([](uint32_t tid, const std::string& data) {
        if (tid == TypeRegistry<SQLResult>::id()) {
            std::cout << "--- Results ---\n" << data << "---------------\n";
        }
    });

    std::vector<std::string> test_queries = {
        "SELECT title, year FROM books WHERE year > 2000",
        "SELECT title, creator FROM movies WHERE creator LIKE '%Smith%'",
        "SELECT title, brief FROM media WHERE year < 1950"
    };

    for (const auto& q : test_queries) {
        std::cout << "\n[Client] Sending: " << q << "\n";
        channel << SQLQuery{q} << flush_msg;
        
        if (channel.wait()) {
            uint32_t tid; std::string payload;
            while (channel.pop(tid, payload)) {} // Triggers callback
        } else {
            std::cout << "[Client] Timeout waiting for server.\n";
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage:\n  " << argv[0] << " server <port>\n  " << argv[0] << " client <host> <port>\n";
        return 1;
    }

    std::string mode = argv[1];
    if (mode == "server" && argc >= 3) {
        run_server(std::stoi(argv[2]));
    } else if (mode == "client" && argc >= 4) {
        run_client(argv[2], std::stoi(argv[3]));
    } else {
        std::cerr << "Invalid arguments.\n";
        return 1;
    }
    return 0;
}
```
