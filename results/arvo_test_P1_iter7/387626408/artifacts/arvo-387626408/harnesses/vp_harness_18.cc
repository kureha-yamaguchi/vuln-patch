#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

// H5: cv::GifDecoder::readData — GIF89a with a background/transparent color
// index that exceeds the declared global/local color-table size.
//
// Root cause (parallel site): the GIF decoder reads color-table entries indexed
// by bgColor / transparentColor taken directly from the stream, asserting only
// that globalColorTableSize > 0, not that the index is within table bounds.
// This mirrors the PNG readHeader bug of trusting file-supplied
// indices/offsets without validating them against the backing buffer.
//
// We assemble a GIF89a container in the harness so the fuzzer starts inside the
// right dialect, and we splice the fuzz bytes into exactly the fields that
// matter: the logical-screen-descriptor packed field (global color table size
// bits), the background color index, the graphic control extension's
// transparent color index, and the image-descriptor packed field. We hand the
// fuzzer the WHOLE range of those index bytes (no clamping to safe values).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    FuzzedDataProvider fdp(data, size);

    // --- Controlling fields carved from the fuzz input (full range) ---
    // Global color table size bits (0..7) -> table has 2^(n+1) entries.
    const uint8_t gct_size_bits = fdp.ConsumeIntegralInRange<uint8_t>(0, 7);
    // Background color index -> may exceed the real table size.
    const uint8_t bg_color = fdp.ConsumeIntegral<uint8_t>();
    // Transparent color index -> may exceed table size.
    const uint8_t transparent_index = fdp.ConsumeIntegral<uint8_t>();
    // GCE packed field (bit0 = transparency flag, disposal method in bits 2-4).
    const uint8_t gce_packed = fdp.ConsumeIntegral<uint8_t>();
    // Logical screen width/height (small, kept sane so a Mat is created).
    const uint8_t screen_w = fdp.ConsumeIntegralInRange<uint8_t>(1, 8);
    const uint8_t screen_h = fdp.ConsumeIntegralInRange<uint8_t>(1, 8);
    // Image descriptor packed byte (local color table flag etc.) - full range.
    const uint8_t img_packed = fdp.ConsumeIntegral<uint8_t>();
    // LZW minimum code size.
    const uint8_t lzw_min = fdp.ConsumeIntegralInRange<uint8_t>(2, 8);

    const int gct_entries = 1 << (gct_size_bits + 1); // 2..256

    std::vector<uint8_t> gif;
    gif.reserve(256);

    auto put = [&](uint8_t b) { gif.push_back(b); };

    // --- Header: "GIF89a" ---
    const char magic[6] = {'G', 'I', 'F', '8', '9', 'a'};
    for (int i = 0; i < 6; i++) put((uint8_t)magic[i]);

    // --- Logical Screen Descriptor ---
    put(screen_w); put(0);      // width  (little-endian)
    put(screen_h); put(0);      // height (little-endian)
    // Packed field: global color table flag = 1 (bit7),
    // color resolution bits (4-6), sort flag (bit3), gct size (bits0-2).
    uint8_t lsd_packed = (uint8_t)(0x80 | (gct_size_bits & 0x07));
    put(lsd_packed);
    put(bg_color);              // background color index (fuzzer controls)
    put(0);                     // pixel aspect ratio

    // --- Global Color Table: gct_entries * 3 bytes ---
    // Fill from the fuzz stream where available, else zero; the point is that
    // bg_color / transparent_index may exceed gct_entries.
    for (int i = 0; i < gct_entries * 3; i++) {
        put(fdp.remaining_bytes() ? fdp.ConsumeIntegral<uint8_t>() : 0);
    }

    // --- Graphic Control Extension ---
    put(0x21);                  // extension introducer
    put(0xF9);                  // graphic control label
    put(0x04);                  // block size
    put(gce_packed);            // packed (disposal method + transparency flag)
    put(0x00); put(0x00);       // delay time
    put(transparent_index);     // transparent color index (fuzzer controls)
    put(0x00);                  // block terminator

    // --- Image Descriptor ---
    put(0x2C);                  // image separator
    put(0x00); put(0x00);       // left
    put(0x00); put(0x00);       // top
    put(screen_w); put(0x00);   // image width
    put(screen_h); put(0x00);   // image height
    put(img_packed);            // packed (local color table flag etc.)

    // If a local color table flag is set, emit a small one from fuzz bytes so
    // the local-table path is also exercised.
    if (img_packed & 0x80) {
        int lct_bits = img_packed & 0x07;
        int lct_entries = 1 << (lct_bits + 1);
        for (int i = 0; i < lct_entries * 3; i++) {
            put(fdp.remaining_bytes() ? fdp.ConsumeIntegral<uint8_t>() : 0);
        }
    }

    // --- Image Data ---
    put(lzw_min);               // LZW minimum code size
    // One or two sub-blocks of LZW data drawn from the fuzz remainder.
    {
        std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();
        size_t off = 0;
        while (off < payload.size()) {
            size_t chunk = payload.size() - off;
            if (chunk > 255) chunk = 255;
            put((uint8_t)chunk);
            for (size_t i = 0; i < chunk; i++) put(payload[off + i]);
            off += chunk;
        }
    }
    put(0x00);                  // image data block terminator

    // --- Trailer ---
    put(0x3B);

    // --- Drive the real public API: GIF decode via imdecode ---
    // IMREAD_UNCHANGED keeps the transparency / original-channel path, which is
    // where the background/transparent index is consumed (readData).
    try {
        cv::Mat buf(1, (int)gif.size(), CV_8UC1, gif.data());
        cv::Mat img = cv::imdecode(buf, cv::IMREAD_UNCHANGED);
        if (!img.empty()) {
            // Touch the result so later stages depend on the decoded content.
            volatile double s = cv::sum(img)[0];
            (void)s;
        }
    } catch (const cv::Exception &) {
        // Library-rejected inputs are fine; we only care about memory safety.
    } catch (...) {
    }

    // Also exercise the multi-page / animation route into the same decoder,
    // since GIF is animation-capable and readData walks frames there too.
    try {
        cv::Mat buf(1, (int)gif.size(), CV_8UC1, gif.data());
        std::vector<cv::Mat> pages;
        cv::imdecodemulti(buf, cv::IMREAD_UNCHANGED, pages);
    } catch (const cv::Exception &) {
    } catch (...) {
    }

    return 0;
}