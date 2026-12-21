#include "mcvmp/lzma1.h"
#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_unpack.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

using namespace mcvmp;

int g_failures = 0;

void expect(bool condition, const char* what) {
    if (condition) {
        std::printf("[ ok ] %s\n", what);
    } else {
        std::printf("[FAIL] %s\n", what);
        ++g_failures;
    }
}

void put16(std::vector<std::uint8_t>& b, std::size_t off, std::uint16_t v) {
    b[off] = static_cast<std::uint8_t>(v);
    b[off + 1] = static_cast<std::uint8_t>(v >> 8);
}

void put32(std::vector<std::uint8_t>& b, std::size_t off, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        b[off + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v >> (8 * i));
    }
}

void put64(std::vector<std::uint8_t>& b, std::size_t off, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        b[off + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v >> (8 * i));
    }
}

std::vector<std::uint8_t> from_hex(const char* hex) {
    std::vector<std::uint8_t> out;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<std::uint8_t> expected_payload() {
    const std::string prefix = "mc-vmp-devirt lzma1 test payload: ";
    std::vector<std::uint8_t> data;
    for (int rep = 0; rep < 2; ++rep) {
        for (char c : prefix) data.push_back(static_cast<std::uint8_t>(c));
        for (int i = 0; i < 32; ++i) data.push_back(static_cast<std::uint8_t>(i));
        data.push_back('!');
    }
    return data;
}

// Поток LZMA1 (lc=3, lp=0, pb=2, dict=1 МиБ) для expected_payload(), сгенерирован Python lzma.
const char* kLzmaStreamHex =
    "003698c1a5f9e3561458536ea764b3ca82f7349342b12f1bdd57f6245e21657fd6414a73749d7157ae6f438780e99b21ce46"
    "4863c71e407869328e41683ed77617da4f879ce0b47fbbffffc547c000";

const std::uint8_t kProps[5] = {0x5D, 0x00, 0x00, 0x10, 0x00};

void write_section_header(std::vector<std::uint8_t>& b, std::size_t off, const char* name, std::uint32_t vsize,
                          std::uint32_t va, std::uint32_t raw_size, std::uint32_t raw_ptr, std::uint32_t chars) {
    std::memset(b.data() + off, 0, 40);
    std::memcpy(b.data() + off, name, std::min<std::size_t>(8, std::strlen(name)));
    put32(b, off + 8, vsize);
    put32(b, off + 12, va);
    put32(b, off + 16, raw_size);
    put32(b, off + 20, raw_ptr);
    put32(b, off + 36, chars);
}

// Минимальный PE с тремя virtual-only секциями и packed-секцией .vmp0,
// внутри которой props, таблица (packed_rva, dest_rva) и LZMA1-поток.
std::vector<std::uint8_t> build_synthetic_packed_pe(const std::vector<std::uint8_t>& stream) {
    const std::size_t headers = 0x400;
    const std::size_t raw_size = 0x800;
    std::vector<std::uint8_t> file(headers + raw_size, 0);
    file[0] = 'M';
    file[1] = 'Z';
    put32(file, 0x3C, 0x80);
    std::memcpy(file.data() + 0x80, "PE\0\0", 4);
    const std::size_t coff = 0x84;
    put16(file, coff + 0, 0x8664);
    put16(file, coff + 2, 4);
    put16(file, coff + 16, 0xF0);
    put16(file, coff + 18, 0x0022);
    const std::size_t opt = coff + 20;
    put16(file, opt + 0, 0x20B);
    put32(file, opt + 16, 0x4000);  // AddressOfEntryPoint в .vmp0
    put32(file, opt + 20, 0x1000);
    put64(file, opt + 24, 0x140000000ull);
    put32(file, opt + 32, 0x1000);
    put32(file, opt + 36, 0x200);
    put32(file, opt + 56, 0x6000);
    put32(file, opt + 60, 0x400);
    put32(file, opt + 108, 16);
    const std::size_t sec = opt + 0xF0;
    write_section_header(file, sec + 0, ".text", 0x200, 0x1000, 0, 0, 0x60000020);
    write_section_header(file, sec + 40, ".rdata", 0x100, 0x2000, 0, 0, 0x40000040);
    write_section_header(file, sec + 80, ".data", 0x100, 0x3000, 0, 0, 0xC0000040);
    write_section_header(file, sec + 120, ".vmp0", 0x2000, 0x4000, 0x800, 0x400, 0x68000060);

    // Псевдослучайное заполнение для высокой энтропии секции точки входа.
    std::uint64_t state = 0x123456789ABCDEF0ull;
    for (std::size_t i = 0; i < raw_size; ++i) {
        state += 0x9E3779B97F4A7C15ull;
        std::uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        file[0x400 + i] = static_cast<std::uint8_t>(z ^ (z >> 31));
    }
    const std::size_t raw = 0x400;
    // props по RVA 0x4100 (raw+0x100)
    std::memcpy(file.data() + raw + 0x100, kProps, 5);
    // специальная запись (props_rva, props_size) и таблица из трёх чанков
    put32(file, raw + 0x118, 0x4100);
    put32(file, raw + 0x11C, 5);
    for (int i = 0; i < 3; ++i) {
        put32(file, raw + 0x120 + static_cast<std::size_t>(i) * 8, 0x4300);         // packed_rva
        put32(file, raw + 0x124 + static_cast<std::size_t>(i) * 8, 0x1000u * (i + 1));  // dest_rva
    }
    std::memcpy(file.data() + raw + 0x300, stream.data(), stream.size());
    return file;
}

void test_lzma_vector() {
    const std::vector<std::uint8_t> stream = from_hex(kLzmaStreamHex);
    const std::vector<std::uint8_t> expected = expected_payload();
    LzmaProps props;
    expect(parse_lzma_props(kProps, props), "parse_lzma_props: 0x5D/1MiB");
    expect(props.lc == 3 && props.lp == 0 && props.pb == 2 && props.dict_size == (1u << 20), "свойства LZMA разобраны");

    std::vector<std::uint8_t> out;
    expect(lzma1_decompress_raw(stream.data(), stream.size(), props, out), "LZMA1-вектор декодирован");
    expect(out == expected, "LZMA1-вектор совпал побайтово");

    std::vector<std::uint8_t> truncated;
    expect(!lzma1_decompress_raw(stream.data(), stream.size() - 12, props, truncated), "обрезанный поток отвергается");
    std::uint8_t bad_props[5] = {0xFF, 0, 0, 0x10, 0};
    LzmaProps bad;
    expect(!parse_lzma_props(bad_props, bad), "некорректный байт свойств отвергается");
}

void test_synthetic_packed_pe() {
    const std::vector<std::uint8_t> stream = from_hex(kLzmaStreamHex);
    const std::vector<std::uint8_t> expected = expected_payload();
    const std::vector<std::uint8_t> packed_file = build_synthetic_packed_pe(stream);

    PeImage pe;
    std::string error;
    expect(pe.parse(packed_file, &error), "синтетический packed PE разобран");
    const VmProtectInfo info = analyze_vmprotect(pe);
    expect(info.is_vmprotect && info.packed_3_10 && !info.has_fptable, "detect: packed VMProtect 3.10+ layout");
    expect(info.entry_section_name == ".vmp0", "detect: секция точки входа .vmp0");
    expect(info.virtual_only_sections.size() == 3, "detect: три virtual-only секции");
    expect(info.pack_table_found && info.pack_props_rva == 0x4100 && info.pack_props_size == 5,
           "detect: найдены props и таблица чанков");
    expect(info.pack_chunks.size() == 3, "detect: три чанка в таблице");

    UnpackedImage unpacked;
    expect(unpack_vmprotect_packed(pe, unpacked, &error), "unpack: образ распакован");
    expect(unpacked.sections_restored == 3, "unpack: восстановлены три секции");
    expect(unpacked.restored_names.size() == 3 && unpacked.restored_names[0] == ".text" &&
               unpacked.restored_names[2] == ".data",
           "unpack: имена восстановленных секций");

    PeImage out_pe;
    expect(out_pe.parse(unpacked.file, &error), "unpack: результат — валидный PE");
    for (std::uint32_t rva : {0x1000u, 0x2000u, 0x3000u}) {
        const std::uint8_t* ptr = out_pe.rva_ptr(rva, expected.size());
        expect(ptr != nullptr && std::memcmp(ptr, expected.data(), expected.size()) == 0,
               "unpack: содержимое секции совпало с LZMA-потоком");
    }
    const std::uint8_t* big = out_pe.rva_ptr(0x4000, 0x800);
    expect(big != nullptr && std::memcmp(big, packed_file.data() + 0x400, 0x800) == 0,
           "unpack: packed-секция сохранена без изменений");
    const VmProtectInfo after = analyze_vmprotect(out_pe);
    expect(!after.packed_3_10, "detect: распакованный образ больше не packed");

    // Порча потока -> ошибка распаковки.
    std::vector<std::uint8_t> broken = packed_file;
    broken[0x400 + 0x300 + 15] ^= 0x40;
    PeImage pe_broken;
    pe_broken.parse(broken, &error);
    UnpackedImage broken_out;
    std::string unpack_error;
    expect(!unpack_vmprotect_packed(pe_broken, broken_out, &unpack_error) && !unpack_error.empty(),
           "unpack: испорченный LZMA-поток даёт ошибку");
}

}  // namespace

int main() {
    test_lzma_vector();
    test_synthetic_packed_pe();
    if (g_failures == 0) {
        std::printf("all unpack tests passed\n");
        return 0;
    }
    std::printf("%d failure(s)\n", g_failures);
    return 1;
}
