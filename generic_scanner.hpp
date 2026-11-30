//
// Created by victor on 11/25/26.
//

#ifndef CROSS_PLATFORM_MEMORY_SCANNER_GENERIC_SCANNER_HPP
#define CROSS_PLATFORM_MEMORY_SCANNER_GENERIC_SCANNER_HPP

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <iostream>
#include <print>
#include <ranges>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

#if defined(_WIN32)
    #include "win_scanner.hpp"
#elif defined(__linux__)
    #include "linux_scanner.hpp"
#else
    #error "Unsupported platform"
#endif

template <typename T>
class GenericScanner {
    static constexpr size_t max_printed_matches = 100;

    ProcHandler<T> p;

    GenericScanner() {
        auto procs = ProcessLister::GetAllProcesses();
        size_t max_length = 0;
        for (const std::string& name : std::views::values(procs))
            max_length = std::max(max_length, name.length());

        for (const auto& proc : procs) {
            std::string formatted_name = std::format("{:<{}}", proc.second, max_length);
            std::print("Name: {}   pid: {}\n", formatted_name, proc.first);
        }

        std::print("Select an open process by entering it's pid:\n>");
        Pid pid;
        std::cin >> pid;
        p = ProcHandler<T>(pid);
    }

public:
    static GenericScanner& get_scanner_instance() {
        static GenericScanner scanner;
        return scanner;
    }

    static T ReadValue() {
        if constexpr (std::is_same_v<T, char>
                   || std::is_same_v<T, signed char>
                   || std::is_same_v<T, unsigned char>) {
            char c{};
            std::cin >> c;
            return static_cast<T>(c);
        } else {
            T data{};
            std::cin >> std::dec >> data;
            return data;
        }
    }

    void Run() {
        bool run = true;
        while (run) {
            std::print("Select an action:\n"
                       "0: Find a value\n"
                       "1. Modify the value at the specified addres\n"
                       "2. Exit\n");
            int val;
            std::cin >> val;
            switch (val) {
                case 0: {
                    std::print("Enter desired value: ");
                    T data = ReadValue();
                    p.Scan(data);
                    const auto& matches = p.Matches();
                    if (matches.size() <= max_printed_matches)
                        for (const auto* addr : matches)
                            std::print("FOUND VALUE {} AT ADDRESS {}\n",
                                       data, static_cast<const void*>(addr));
                    std::print("Matches: {}\n", matches.size());
                    break;
                }
                case 1: {
                    void* addr;
                    std::print("Enter the address you want to write at (hex): ");
                    std::cin >> std::hex >> addr;
                    std::print("Enter the new value: ");
                    T data = ReadValue();
                    try {
                        p.Write(addr, data);
                        std::print("Wrote value at {}\n", addr);
                    } catch (const std::exception& e) {
                        std::print("{}\n", e.what());
                    }
                    break;
                }
                case 2: {
                    run = false;
                    break;
                }
                default: {
                    std::print("Invalid action\n");
                    break;
                }
            }
        }
        std::cin.clear();
    }
};

using ScanTypes = std::tuple<char, unsigned char, int16_t, uint16_t, int32_t,
                             uint32_t, int64_t, uint64_t, float, double>;

inline constexpr std::array<std::string_view, 10> type_names{
    "char8", "uchar8", "int16", "uint16", "int32",
    "uint32", "int64", "uint64", "float32", "float64"};

static_assert(type_names.size() == std::tuple_size_v<ScanTypes>,
              "every type in ScanTypes needs a name in type_names");

class MemoryScanner {
    static constexpr size_t default_type = 4;
    static_assert(std::is_same_v<std::tuple_element_t<default_type, ScanTypes>, int32_t>);

    size_t wanted_type = default_type;

    template <size_t... I>
    void RunFor(std::index_sequence<I...>) const {
        (void)((wanted_type == I
                && (GenericScanner<std::tuple_element_t<I, ScanTypes>>::get_scanner_instance().Run(), true))
               || ...);
    }

public:
    MemoryScanner() {
        std::print("Select value type:\n");
        for (size_t i = 0; i < type_names.size(); ++i) {
            if (i % 2 == 0) std::print(" {}: {:<12}", i, type_names[i]);
            else            std::print("{}: {}\n", i, type_names[i]);
        }
        std::print(">");
        size_t t = default_type;
        std::cin >> t;
        if (t < type_names.size()) wanted_type = t;
        std::print("{}\n", type_names[wanted_type]);
    }

    void RunScanner() const {
        RunFor(std::make_index_sequence<std::tuple_size_v<ScanTypes>>{});
    }
};

#endif //CROSS_PLATFORM_MEMORY_SCANNER_GENERIC_SCANNER_HPP
