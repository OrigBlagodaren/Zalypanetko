#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

using logprintf_t = void(*)(const char* format, ...);
static logprintf_t logprintf = nullptr;

using recvfrom_t = ssize_t(*)(int, void*, size_t, int, struct sockaddr*, socklen_t*);
using recvmsg_t = ssize_t(*)(int, struct msghdr*, int);

static recvfrom_t orig_recvfrom = nullptr;
static recvmsg_t orig_recvmsg = nullptr;

static void LogUdpPacket(const char* fn, const void* buf, ssize_t ret, const struct sockaddr* src_addr) {
    if (ret <= 0 || !buf || !src_addr || src_addr->sa_family != AF_INET) return;
    const auto* data = static_cast<const uint8_t*>(buf);
    const auto* addr_in = reinterpret_cast<const struct sockaddr_in*>(src_addr);

    if (ret >= 4 && data[0] == 'S' && data[1] == 'A' && data[2] == 'M' && data[3] == 'P') return;

    static int log_count = 0;
    if (log_count < 40 && logprintf) {
        char ip_str[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &(addr_in->sin_addr), ip_str, sizeof(ip_str));
        uint16_t port = ntohs(addr_in->sin_port);

        char hex_dump[64]{};
        int dump_len = (ret > 16) ? 16 : static_cast<int>(ret);
        for (int i = 0; i < dump_len; ++i) {
            std::snprintf(hex_dump + i * 3, 4, "%02X ", data[i]);
        }

        logprintf("[HassleBridge %s] %s:%u | len=%zd | bytes: %s", fn, ip_str, port, ret, hex_dump);
        log_count++;
    }
}

static ssize_t hooked_recvfrom(int sockfd, void* buf, size_t len, int flags, struct sockaddr* src_addr, socklen_t* addrlen) {
    ssize_t ret = orig_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
    LogUdpPacket("recvfrom", buf, ret, src_addr);
    return ret;
}

static ssize_t hooked_recvmsg(int sockfd, struct msghdr* msg, int flags) {
    ssize_t ret = orig_recvmsg(sockfd, msg, flags);
    if (ret > 0 && msg && msg->msg_iovlen > 0 && msg->msg_name) {
        LogUdpPacket("recvmsg", msg->msg_iov[0].iov_base, ret, static_cast<struct sockaddr*>(msg->msg_name));
    }
    return ret;
}

static int install_got_hooks() {
    uintptr_t base = 0;
    FILE* f = std::fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strstr(line, "samp03svr") || std::strstr(line, "r-xp")) {
            base = static_cast<uintptr_t>(std::strtoul(line, nullptr, 16));
            break;
        }
    }
    std::fclose(f);
    if (!base) return 0;

    auto* ehdr = reinterpret_cast<Elf32_Ehdr*>(base);
    auto* phdr = reinterpret_cast<Elf32_Phdr*>(base + ehdr->e_phoff);

    Elf32_Dyn* dyn = nullptr;
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        if (phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<Elf32_Dyn*>(phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const char* strtab = nullptr;
    Elf32_Sym* symtab = nullptr;
    Elf32_Rel* jmprel = nullptr;
    size_t pltrelsz = 0;

    for (; dyn->d_tag != DT_NULL; ++dyn) {
        if (dyn->d_tag == DT_STRTAB) strtab = reinterpret_cast<const char*>(dyn->d_un.d_ptr);
        else if (dyn->d_tag == DT_SYMTAB) symtab = reinterpret_cast<Elf32_Sym*>(dyn->d_un.d_ptr);
        else if (dyn->d_tag == DT_JMPREL) jmprel = reinterpret_cast<Elf32_Rel*>(dyn->d_un.d_ptr);
        else if (dyn->d_tag == DT_PLTRELSZ) pltrelsz = dyn->d_un.d_val;
    }
    if (!strtab || !symtab || !jmprel || !pltrelsz) return 0;

    int hooked = 0;
    size_t count = pltrelsz / sizeof(Elf32_Rel);
    for (size_t i = 0; i < count; ++i) {
        uint32_t sym_idx = ELF32_R_SYM(jmprel[i].r_info);
        const char* name = strtab + symtab[sym_idx].st_name;
        if (std::strcmp(name, "recvfrom") == 0) {
            auto* got_entry = reinterpret_cast<uintptr_t*>(jmprel[i].r_offset);
            uintptr_t page_start = reinterpret_cast<uintptr_t>(got_entry) & ~0xFFF;
            mprotect(reinterpret_cast<void*>(page_start), 4096, PROT_READ | PROT_WRITE);
            orig_recvfrom = reinterpret_cast<recvfrom_t>(*got_entry);
            *got_entry = reinterpret_cast<uintptr_t>(&hooked_recvfrom);
            hooked++;
        } else if (std::strcmp(name, "recvmsg") == 0) {
            auto* got_entry = reinterpret_cast<uintptr_t*>(jmprel[i].r_offset);
            uintptr_t page_start = reinterpret_cast<uintptr_t>(got_entry) & ~0xFFF;
            mprotect(reinterpret_cast<void*>(page_start), 4096, PROT_READ | PROT_WRITE);
            orig_recvmsg = reinterpret_cast<recvmsg_t>(*got_entry);
            *got_entry = reinterpret_cast<uintptr_t>(&hooked_recvmsg);
            hooked++;
        }
    }
    return hooked;
}

extern "C" {
    __attribute__((visibility("default"))) unsigned int Supports() {
        return 0x0200 | 0x10000;
    }

    __attribute__((visibility("default"))) bool Load(void** ppData) {
        logprintf = reinterpret_cast<logprintf_t>(ppData[0]);
        int count = install_got_hooks();
        if (logprintf) {
            logprintf("[HassleBridge] Loaded! Hooks installed: %d", count);
        }
        return true;
    }

    __attribute__((visibility("default"))) void Unload() {}
    __attribute__((visibility("default"))) void ProcessTick() {}
}
