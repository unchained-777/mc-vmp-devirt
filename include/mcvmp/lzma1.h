#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mcvmp {

// Параметры LZMA1 из 5-байтового заголовка свойств (как в LZMA SDK / VMProtect packer).
struct LzmaProps {
    int lc = 3;
    int lp = 0;
    int pb = 2;
    std::uint32_t dict_size = 1u << 24;
};

bool parse_lzma_props(const std::uint8_t props[5], LzmaProps& out);

// Декодирует «сырой» поток LZMA1 (без заголовка, с end-of-stream маркером).
// Реализация перенесена из алгоритма LZMA SDK (Igor Pavlov, public domain)
// в компактном виде: без словаря-кольца, вывод сразу в out.
bool lzma1_decompress_raw(const std::uint8_t* input, std::size_t input_size, const LzmaProps& props,
                          std::vector<std::uint8_t>& out, std::size_t max_output = 256u * 1024u * 1024u);

}  // namespace mcvmp
