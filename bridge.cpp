#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

extern "C" {
    using logprintf_t = void(*)(const char* format, ...);
    logprintf_t logprintf = nullptr;

    __attribute__((visibility("default"))) unsigned int Supports() {
        return 0x0200 | 0x10000; // SUPPORTS_VERSION | SUPPORTS_PROCESS_TICK
    }

    __attribute__((visibility("default"))) bool Load(void** ppData) {
        logprintf = reinterpret_cast<logprintf_t>(ppData[0]);
        if (logprintf) {
            logprintf("[HassleBridge] Plugin loaded successfully! Listening UDP...");
        }
        return true;
    }

    __attribute__((visibility("default"))) void Unload() {
        if (logprintf) {
            logprintf("[HassleBridge] Plugin unloaded.");
        }
    }

    __attribute__((visibility("default"))) void ProcessTick() {}
}

using recvfrom_t = ssize_t(*)(int, void*, size_t, int, struct sockaddr*, socklen_t*);
static recvfrom_t real_recvfrom = nullptr;

extern "C" __attribute__((visibility("default")))
ssize_t recvfrom(int sockfd, void* buf, size_t len, int flags, struct sockaddr* src_addr, socklen_t* addrlen) {
    if (!real_recvfrom) {
        real_recvfrom = reinterpret_cast<recvfrom_t>(dlsym(RTLD_NEXT, "recvfrom"));
    }

    ssize_t ret = real_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
    if (ret > 0 && buf && src_addr && src_addr->sa_family == AF_INET) {
        auto* data = static_cast<uint8_t*>(buf);
        auto* addr_in = reinterpret_cast<struct sockaddr_in*>(src_addr);

        // Игнорируем стандартные SAMP-запросы мониторинга ('S','A','M','P')
        if (!(ret >= 4 && data[0] == 'S' && data[1] == 'A' && data[2] == 'M' && data[3] == 'P')) {
            static int log_count = 0;
            if (log_count < 30 && logprintf) {
                char ip_str[INET_ADDRSTRLEN]{};
                inet_ntop(AF_INET, &(addr_in->sin_addr), ip_str, sizeof(ip_str));
                uint16_t port = ntohs(addr_in->sin_port);

                char hex_dump[64]{};
                int dump_len = (ret > 16) ? 16 : static_cast<int>(ret);
                for (int i = 0; i < dump_len; ++i) {
                    std::snprintf(hex_dump + i * 3, 4, "%02X ", data[i]);
                }

                logprintf("[HassleBridge UDP] %s:%u | len=%zd | bytes: %s", ip_str, port, ret, hex_dump);
                log_count++;
            }
        }
    }
    return ret;
}
