#ifndef CROSS_PLATFORM_MEMORY_SCANNER_WINDOWS_SCANNER_HPP
#define CROSS_PLATFORM_MEMORY_SCANNER_WINDOWS_SCANNER_HPP

#include <algorithm>
#include <cstring>
#include <format>
#include <print>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <tlhelp32.h>

using Pid = DWORD;
using ProcHandle = HANDLE;

template <typename T>
class ProcHandler {
    static_assert(std::is_trivially_copyable_v<T>,
                  "ProcHandler<T> requires a trivially copyable T "
                  "(raw bytes are copied to/from the target process).");

    using m_byte = unsigned char;

    ProcHandle proc;
    std::vector<m_byte*> mem_list;

public:
    ProcHandler() {proc = nullptr; mem_list.clear();}

    explicit ProcHandler(Pid pid) {
        proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (proc == nullptr) {
            throw std::runtime_error(
                std::format("Cannot open process (code of error: {}). "
                            "Try running as administrator.", GetLastError()));
        }
    }

    ~ProcHandler() {
        if (proc != nullptr) {
            CloseHandle(proc);
        }
    }

    ProcHandler(const ProcHandler&)            = delete;
    ProcHandler& operator=(const ProcHandler&) = delete;

    ProcHandler(ProcHandler&& other) noexcept
        : proc(other.proc), mem_list(std::move(other.mem_list)) {
        other.proc = nullptr;
    }
    ProcHandler& operator=(ProcHandler&& other) noexcept {
        if (this != &other) {
            if (proc != nullptr) CloseHandle(proc);
            proc           = other.proc;
            mem_list       = std::move(other.mem_list);
            other.proc     = nullptr;
        }
        return *this;
    }

    T ReadAtAddr(const void* addr) const {
        T data;
        SIZE_T bytesRead = 0;
        if (!ReadProcessMemory(proc, addr, &data, sizeof(T), &bytesRead)
            || bytesRead != sizeof(T)) {
            throw std::runtime_error(
                std::format("Read error at {} (code {})", addr, GetLastError()));
        }
        return data;
    }

    bool TryRead(const void* addr, T& out) const {
        SIZE_T bytesRead = 0;
        return ReadProcessMemory(proc, addr, &out, sizeof(T), &bytesRead)
               && bytesRead == sizeof(T);
    }

    void Write(void* addr, const T& data) {
        SIZE_T bytesWritten = 0;
        if (!WriteProcessMemory(proc, addr, &data, sizeof(T), &bytesWritten)
            || bytesWritten != sizeof(T)) {
            throw std::runtime_error(
                std::format("Write error at {} (code {})", addr, GetLastError()));
        }
    }

    void Scan(const T& desiredVal) {
        if (mem_list.empty()) {
            SYSTEM_INFO sys_info{};
            GetNativeSystemInfo(&sys_info);

            auto* min_addr = static_cast<m_byte*>(sys_info.lpMinimumApplicationAddress);
            auto* max_addr = static_cast<m_byte*>(sys_info.lpMaximumApplicationAddress);

            const SIZE_T page = sys_info.dwPageSize ? sys_info.dwPageSize : 0x1000;
            std::vector<m_byte> buffer(chunk_size + sizeof(T));

            MEMORY_BASIC_INFORMATION mbi{};
            m_byte* curr = min_addr;

            while (curr < max_addr
                   && VirtualQueryEx(proc, curr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                auto* region_base = static_cast<m_byte*>(mbi.BaseAddress);
                const SIZE_T region_size = mbi.RegionSize;

                DWORD prot = mbi.Protect & 0xFF;
                bool writable = (prot == PAGE_READWRITE
                              || prot == PAGE_WRITECOPY
                              || prot == PAGE_EXECUTE_READWRITE
                              || prot == PAGE_EXECUTE_WRITECOPY);
                bool guarded = (mbi.Protect & PAGE_GUARD) != 0;
                bool readable = (mbi.State == MEM_COMMIT) && writable && !guarded;

                if (readable && region_size >= sizeof(T)) {
                    for (SIZE_T off = 0; off < region_size; off += chunk_size) {
                        const SIZE_T len = std::min(chunk_size, region_size - off);
                        if (MatchRange(region_base, region_size, off, len, false,
                                       desiredVal, buffer)) {
                            continue;
                        }
                        for (SIZE_T p = off; p < off + len; p += page) {
                            MatchRange(region_base, region_size, p,
                                       std::min(page, off + len - p), true,
                                       desiredVal, buffer);
                        }
                    }
                }
                curr = region_base + region_size;
            }
        }
        else {
            Refine(desiredVal);
        }
    }

    [[nodiscard]] const std::vector<m_byte*>& Matches() const { return mem_list; }

private:
    static constexpr SIZE_T chunk_size = SIZE_T{1} << 20;
    static constexpr SIZE_T gap_limit = 0x1000;

    SIZE_T ReadBytes(const m_byte* addr, m_byte* out, SIZE_T len) const {
        SIZE_T bytesRead = 0;
        return ReadProcessMemory(proc, addr, out, len, &bytesRead) ? bytesRead : 0;
    }

    bool MatchRange(m_byte* region_base, SIZE_T region_size, SIZE_T off, SIZE_T len,
                    bool allow_partial, const T& desiredVal, std::vector<m_byte>& buffer) {
        const SIZE_T toRead = std::min<SIZE_T>(len + sizeof(T) - 1, region_size - off);
        const SIZE_T got = ReadBytes(region_base + off, buffer.data(), toRead);
        if (got < toRead && !allow_partial) {
            return false;
        }
        for (SIZE_T i = 0; i < len && i + sizeof(T) <= got; ++i) {
            T data;
            std::memcpy(&data, buffer.data() + i, sizeof(T));
            if (data == desiredVal) {
                mem_list.push_back(region_base + off + i);
            }
        }
        return true;
    }

    void Refine(const T& desiredVal) {
        std::vector<m_byte> buffer(chunk_size + sizeof(T));
        size_t kept = 0;
        for (size_t first = 0; first < mem_list.size();) {
            m_byte* span_start = mem_list[first];
            size_t last = first;
            while (last + 1 < mem_list.size()
                   && mem_list[last + 1] > mem_list[last]
                   && static_cast<SIZE_T>(mem_list[last + 1] - mem_list[last]) <= gap_limit
                   && static_cast<SIZE_T>(mem_list[last + 1] - span_start) + sizeof(T) <= chunk_size) {
                ++last;
            }
            const SIZE_T span = static_cast<SIZE_T>(mem_list[last] - span_start) + sizeof(T);
            const SIZE_T got = ReadBytes(span_start, buffer.data(), span);

            for (size_t k = first; k <= last; ++k) {
                const SIZE_T rel = static_cast<SIZE_T>(mem_list[k] - span_start);
                T data;
                bool ok = true;
                if (rel + sizeof(T) <= got) {
                    std::memcpy(&data, buffer.data() + rel, sizeof(T));
                } else {
                    ok = TryRead(mem_list[k], data);
                }
                if (ok && data == desiredVal) {
                    mem_list[kept++] = mem_list[k];
                }
            }
            first = last + 1;
        }
        mem_list.resize(kept);
    }
};

class ProcessLister {
public:
    static std::unordered_map<Pid, std::string> GetAllProcesses() {
        std::unordered_map<Pid, std::string> map;
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            return map;
        }

        PROCESSENTRY32 pe32{};
        pe32.dwSize = sizeof(PROCESSENTRY32);

        if (Process32First(snapshot, &pe32)) {
            do {
                map.emplace(pe32.th32ProcessID, pe32.szExeFile);
            } while (Process32Next(snapshot, &pe32));
        }

        CloseHandle(snapshot);
        return map;
    }
};

#endif