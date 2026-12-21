#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace mcvmp {

// Минимальный переносимый разбор PE32+ (x64). Без windows.h: все поля читаются
// вручную little-endian с проверкой границ, поэтому парсер одинаково работает
// на Windows и Linux и не доверяет заголовкам файла.
struct PeSection {
    std::string name;
    std::uint32_t virtual_size = 0;
    std::uint32_t virtual_address = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t characteristics = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;
};

struct PeImage {
    std::vector<std::uint8_t> file;
    std::uint64_t image_base = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    std::uint32_t entry_point_rva = 0;
    std::uint16_t machine = 0;
    std::uint16_t subsystem = 0;
    std::vector<PeSection> sections;

    bool parse_file(const std::string& path, std::string* error = nullptr);
    bool parse(const std::vector<std::uint8_t>& bytes, std::string* error = nullptr);

    // Перевод RVA в файловое смещение с проверкой, что диапазон реально лежит
    // в raw-данных (а не только в виртуальной части секции).
    bool rva_to_offset(std::uint32_t rva, std::size_t size, std::size_t& offset) const;
    const std::uint8_t* rva_ptr(std::uint32_t rva, std::size_t size) const;
    bool read_rva(std::uint32_t rva, std::size_t size, std::vector<std::uint8_t>& out) const;

    const PeSection* section_for_rva(std::uint32_t rva) const;
    bool rva_in_image(std::uint32_t rva, std::size_t size) const;
    bool is_executable_rva(std::uint32_t rva) const;

    bool va_to_rva(std::uint64_t va, std::uint32_t& rva) const;
    const std::uint8_t* va_ptr(std::uint64_t va, std::size_t size) const;
};

}  // namespace mcvmp
