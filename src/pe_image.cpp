#include "mcvmp/pe_image.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>

namespace mcvmp {
namespace {

std::uint16_t rd16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0] | (static_cast<std::uint16_t>(p[1]) << 8));
}

std::uint32_t rd32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint64_t rd64(const std::uint8_t* p) {
    return static_cast<std::uint64_t>(rd32(p)) | (static_cast<std::uint64_t>(rd32(p + 4)) << 32);
}

bool fail(std::string* error, const std::string& message) {
    if (error != nullptr) {
        *error = message;
    }
    return false;
}

std::string section_name(const std::uint8_t* raw) {
    std::string name;
    for (int i = 0; i < 8 && raw[i] != 0; ++i) {
        name.push_back(static_cast<char>(raw[i]));
    }
    return name;
}

}  // namespace

bool PeImage::parse_file(const std::string& path, std::string* error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return fail(error, "не удалось открыть файл: " + path);
    }
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return parse(bytes, error);
}

bool PeImage::parse(const std::vector<std::uint8_t>& bytes, std::string* error) {
    file = bytes;
    sections.clear();
    image_base = 0;
    size_of_image = 0;
    size_of_headers = 0;
    entry_point_rva = 0;
    machine = 0;
    subsystem = 0;

    if (file.size() < 0x40) {
        return fail(error, "файл слишком мал для DOS-заголовка");
    }
    if (file[0] != 'M' || file[1] != 'Z') {
        return fail(error, "нет MZ-сигнатуры");
    }
    const std::uint32_t lfanew = rd32(file.data() + 0x3C);
    if (lfanew < 0x40 || static_cast<std::uint64_t>(lfanew) + 24 > file.size()) {
        return fail(error, "e_lfanew вне файла");
    }
    if (std::memcmp(file.data() + lfanew, "PE\0\0", 4) != 0) {
        return fail(error, "нет PE-сигнатуры");
    }

    const std::size_t coff = static_cast<std::size_t>(lfanew) + 4;
    machine = rd16(file.data() + coff + 0);
    const std::uint16_t section_count = rd16(file.data() + coff + 2);
    const std::uint16_t optional_size = rd16(file.data() + coff + 16);
    const std::size_t optional = coff + 20;
    if (section_count == 0 || section_count > 256) {
        return fail(error, "недопустимое число секций");
    }
    if (optional_size < 112 || optional + optional_size > file.size()) {
        return fail(error, "усечённый или некорректный optional header");
    }
    const std::uint16_t magic = rd16(file.data() + optional);
    if (magic != 0x20B) {
        return fail(error, "поддерживается только PE32+ (x64)");
    }

    entry_point_rva = rd32(file.data() + optional + 16);
    image_base = rd64(file.data() + optional + 24);
    size_of_image = rd32(file.data() + optional + 56);
    size_of_headers = rd32(file.data() + optional + 60);
    subsystem = rd16(file.data() + optional + 68);

    const std::size_t section_table = optional + optional_size;
    if (section_table + static_cast<std::size_t>(section_count) * 40 > file.size()) {
        return fail(error, "таблица секций выходит за конец файла");
    }

    for (std::uint16_t i = 0; i < section_count; ++i) {
        const std::uint8_t* raw = file.data() + section_table + static_cast<std::size_t>(i) * 40;
        PeSection section;
        section.name = section_name(raw);
        section.virtual_size = rd32(raw + 8);
        section.virtual_address = rd32(raw + 12);
        section.raw_size = rd32(raw + 16);
        section.raw_offset = rd32(raw + 20);
        section.characteristics = rd32(raw + 36);
        section.readable = (section.characteristics & 0x40000000u) != 0;
        section.writable = (section.characteristics & 0x80000000u) != 0;
        section.executable = (section.characteristics & 0x20000000u) != 0;
        if (section.raw_size != 0) {
            if (static_cast<std::uint64_t>(section.raw_offset) + section.raw_size > file.size()) {
                return fail(error, "секция " + section.name + " выходит за конец файла");
            }
        }
        if (static_cast<std::uint64_t>(section.virtual_address) + section.raw_size > 0x100000000ull) {
            return fail(error, "секция " + section.name + " имеет некорректный RVA");
        }
        sections.push_back(std::move(section));
    }
    if (size_of_image == 0 || size_of_image > 0x80000000u) {
        return fail(error, "некорректный SizeOfImage");
    }
    return true;
}

const PeSection* PeImage::section_for_rva(std::uint32_t rva) const {
    for (const PeSection& section : sections) {
        const std::uint64_t span = std::max(section.virtual_size, section.raw_size);
        if (span == 0) {
            continue;
        }
        const std::uint64_t begin = section.virtual_address;
        const std::uint64_t end = begin + span;
        if (rva >= begin && rva < end) {
            return &section;
        }
    }
    return nullptr;
}

bool PeImage::rva_to_offset(std::uint32_t rva, std::size_t size, std::size_t& offset) const {
    if (rva < size_of_headers) {
        const std::uint64_t end = static_cast<std::uint64_t>(rva) + size;
        if (end > size_of_headers || end > file.size()) {
            return false;
        }
        offset = rva;
        return true;
    }
    for (const PeSection& section : sections) {
        if (rva < section.virtual_address) {
            continue;
        }
        const std::uint64_t delta = static_cast<std::uint64_t>(rva) - section.virtual_address;
        if (delta >= section.raw_size) {
            continue;
        }
        if (delta + size > section.raw_size) {
            return false;
        }
        const std::uint64_t file_offset = static_cast<std::uint64_t>(section.raw_offset) + delta;
        if (file_offset + size > file.size()) {
            return false;
        }
        offset = static_cast<std::size_t>(file_offset);
        return true;
    }
    return false;
}

const std::uint8_t* PeImage::rva_ptr(std::uint32_t rva, std::size_t size) const {
    std::size_t offset = 0;
    if (!rva_to_offset(rva, size, offset)) {
        return nullptr;
    }
    return file.data() + offset;
}

bool PeImage::read_rva(std::uint32_t rva, std::size_t size, std::vector<std::uint8_t>& out) const {
    const std::uint8_t* ptr = rva_ptr(rva, size);
    if (ptr == nullptr) {
        return false;
    }
    out.assign(ptr, ptr + size);
    return true;
}

bool PeImage::rva_in_image(std::uint32_t rva, std::size_t size) const {
    const std::uint64_t end = static_cast<std::uint64_t>(rva) + size;
    return end <= size_of_image;
}

bool PeImage::is_executable_rva(std::uint32_t rva) const {
    const PeSection* section = section_for_rva(rva);
    return section != nullptr && section->executable;
}

bool PeImage::va_to_rva(std::uint64_t va, std::uint32_t& rva) const {
    if (va < image_base) {
        return false;
    }
    const std::uint64_t diff = va - image_base;
    if (diff >= size_of_image) {
        return false;
    }
    rva = static_cast<std::uint32_t>(diff);
    return true;
}

const std::uint8_t* PeImage::va_ptr(std::uint64_t va, std::size_t size) const {
    std::uint32_t rva = 0;
    if (!va_to_rva(va, rva)) {
        return nullptr;
    }
    return rva_ptr(rva, size);
}

}  // namespace mcvmp
