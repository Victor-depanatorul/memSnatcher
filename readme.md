# memSnatcher

**A cross-platform memory scanner written in modern C++23.** Pick a process, search its memory for a value, narrow the results down as the value changes, then write a new one in its place. It works the same way as the "first scan / next scan" workflow in tools like Cheat Engine, but in a small, readable codebase.

```
Select value type:
 0: char8       1: uchar8
 2: int16       3: uint16
 4: int32       5: uint32
 6: int64       7: uint64
 8: float32     9: float64
>4
int32
...
Select an action:
0: Find a value
1. Modify the value at the specified addres
2. Exit
0
Enter desired value: 1337
Matches: 48211
0
Enter desired value: 1336
FOUND VALUE 1336 AT ADDRESS 0x1ff800ffffe
Matches: 1
1
Enter the address you want to write at (hex): 1ff800ffffe
Enter the new value: 9999
Wrote value at 0x1ff800ffffe
```

## Features

- **Windows and Linux** behind a single generic front end. macOS is planned.
- **10 value types**: `char8`, `uchar8`, `int16`, `uint16`, `int32`, `uint32`, `int64`, `uint64`, `float32`, `float64`.
- **Exact scanning**: every byte offset is checked, so unaligned values are found too. Values that cross a read boundary are also caught.
- **Iterative narrowing**: the first scan searches all writable memory. Each later scan only re-checks the addresses that still match.
- **Write support**: change the value at any address in the target process.
- **Fast reads**: memory is read in 1 MiB chunks. When filtering, nearby candidate addresses are grouped into a single read (see [Performance](#performance)).

## How it works

```
 main.cpp
    │
    ▼
 MemoryScanner ── you pick a type at runtime (0–9)
    │               RunFor<index_sequence> turns that index into a
    │               compile-time type T, with no switch statement
    ▼
 GenericScanner<T> ── lists processes, runs the menu, prints results
    │
    ▼
 ProcHandler<T> ── platform-specific: open, read, write, scan
    ├── win_scanner.hpp    VirtualQueryEx + ReadProcessMemory
    └── linux_scanner.hpp  /proc/<pid>/maps + process_vm_readv
```

### Type dispatch at compile time

All the supported types are listed once, in a single `std::tuple`:

```cpp
using ScanTypes = std::tuple<char, unsigned char, int16_t, uint16_t, int32_t,
                             uint32_t, int64_t, uint64_t, float, double>;
```

The menu, the type names and the dispatch are all generated from that list. A fold expression over `std::index_sequence` turns the index you type at runtime into a `GenericScanner<T>` instance. This is the same technique `std::visit` uses. To add a new type, add it to the tuple and give it a name. A `static_assert` makes the build fail if you forget the name.

### Scanning

1. **First scan**: walk every committed, writable region of the target process (pages that are guarded or read-only are skipped). Read each region in 1 MiB chunks. A value is compared at every byte offset with `memcpy`, so unaligned reads are safe. Each chunk reads `sizeof(T) - 1` bytes past its end, so a value that crosses two chunks is not missed. If part of a chunk can't be read, the chunk is retried page by page, so the readable pages are still scanned.
2. **Next scans**: the candidate addresses are kept in ascending order. Addresses that are close together are grouped and read with one call, then filtered in place.

## Building

**Requirements**

- CMake 4.1+
- A C++23 compiler with `<print>`:
  - **GCC 14+**. On Windows, use MSYS2 UCRT64. The MinGW bundled with CLion (GCC 13) is too old.
  - **Clang** with libc++. CMake adds `-stdlib=libc++` automatically.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

On Windows with MinGW GCC, CMake links `stdc++exp` automatically. That library is where `std::print`'s console support lives.

> **Using CLion?** Open `CMakeLists.txt` as a project, not the folder. Then set the toolchain to `C:\msys64\ucrt64` under *Settings → Build, Execution, Deployment → Toolchains*.

## Permissions

| Platform | What you need |
|---|---|
| Windows | Your user must be able to open the process with `PROCESS_ALL_ACCESS`. For elevated processes, run the scanner as administrator. |
| Linux | `process_vm_readv` follows ptrace rules. Run the scanner as root, or set `kernel.yama.ptrace_scope` to `0` and scan processes owned by your user. |

## Performance

These are first-scan times on a target process holding 1 GiB of data (Intel i7-9700, Windows, best of 3 runs):

| Version | Rare value (1 hit) | Value `0` (~4.4 M hits) | Next scan over ~4.4 M candidates |
|---|---|---|---|
| Page-by-page reads, print every hit | 1205 ms | 7590 ms | 12115 ms |
| **1 MiB chunks, grouped next scan** | **~600 ms** | **~650 ms** | **~12 ms** |

Most of the gain comes from making fewer system calls: about 1,000 reads per GiB instead of about 262,000. Printing is capped at 100 addresses, because printing millions of hits took longer than the scan itself.

## Roadmap

- [ ] macOS support (`mach_vm_read`)
- [ ] Multi-threaded first scan. A prototype with one worker per hardware thread scanned the same 1 GiB in ~120 ms.
- [ ] "Changed / unchanged / increased / decreased" scans, for values you don't know
- [ ] Byte-pattern (AOB) search with patterns parsed at compile time

## Disclaimer

memSnatcher reads and writes another process's memory. Use it only on software you own or have permission to inspect, such as your own programs or offline single-player games. Never use it on online games or software protected by anti-cheat.
