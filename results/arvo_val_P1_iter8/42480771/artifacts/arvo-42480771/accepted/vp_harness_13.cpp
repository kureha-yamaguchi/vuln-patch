#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Helpers to emit big-endian integers into a byte vector.
static void put8(std::vector<uint8_t> &v, uint8_t x) { v.push_back(x); }
static void put16(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put64(std::vector<uint8_t> &v, uint64_t x) {
    for (int i = 7; i >= 0; i--) v.push_back((x >> (i * 8)) & 0xff);
}

// Patch the 4-byte section length field that starts at offset 'at'.
static void patch32(std::vector<uint8_t> &v, size_t at, uint32_t x) {
    v[at + 0] = (x >> 24) & 0xff;
    v[at + 1] = (x >> 16) & 0xff;
    v[at + 2] = (x >> 8) & 0xff;
    v[at + 3] = x & 0xff;
}

static const char *MEMNAME = "/vsimem/gribcmplx.grib2";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }

    // Carve the fields that control the gbits/comunpack overrun from fuzz bytes.
    // These are deliberately NOT clamped to "safe" values: the fuzzer owns the
    // relationship between ndpts/nbits and the section-7 payload length.
    uint32_t Nx = 1, Ny = 1;
    uint8_t nbits = 8;
    uint8_t drsSel = 2;          // 2 or 3 -> complex packing -> comunpack
    uint32_t sect7payload = 0;   // number of packed data bytes we actually emit

    if (size >= 12) {
        Nx = ((uint32_t)data[0] << 8) | data[1];
        Ny = ((uint32_t)data[2] << 8) | data[3];
        nbits = data[4];
        drsSel = (data[5] & 1) ? 3 : 2;     // template 5.2 or 5.3
        sect7payload = ((uint32_t)data[6] << 8) | data[7];
    }

    // Keep grid size bounded so we don't OOM the allocator before reaching the
    // unpacker (the vulnerability is a short-buffer READ, not an alloc).
    Nx = (Nx & 0x3ff);
    Ny = (Ny & 0x3ff);
    if (Nx == 0) Nx = 1;
    if (Ny == 0) Ny = 1;
    sect7payload &= 0x1ff;  // deliberately usually far too small for ndpts*nbits

    // Remaining fuzz bytes become part of the packed payload so mutations vary
    // the actual data section content.
    const uint8_t *tail = (size > 12) ? data + 12 : nullptr;
    size_t tailLen = (size > 12) ? size - 12 : 0;

    std::vector<uint8_t> g;
    g.reserve(256 + tailLen);

    // ---- Section 0 (Indicator) : 16 bytes ----
    g.push_back('G'); g.push_back('R'); g.push_back('I'); g.push_back('B');
    put16(g, 0);          // reserved
    put8(g, 0);           // discipline
    put8(g, 2);           // edition 2
    put64(g, 0);          // total length (patched at end)

    // ---- Section 1 (Identification) : length 21 ----
    size_t s1 = g.size();
    put32(g, 0);          // length placeholder
    put8(g, 1);           // section number
    put16(g, 7);          // centre
    put16(g, 0);          // subcentre
    put8(g, 2);           // master tables version
    put8(g, 1);           // local tables version
    put8(g, 1);           // significance of ref time
    put16(g, 2022);       // year
    put8(g, 6); put8(g, 20); put8(g, 6); put8(g, 0); put8(g, 0); // mon day hr min sec
    put8(g, 0);           // production status
    put8(g, 1);           // type of data
    patch32(g, s1, (uint32_t)(g.size() - s1));

    // ---- Section 3 (Grid Definition) : template 3.0 (lat/lon) ----
    size_t s3 = g.size();
    put32(g, 0);          // length placeholder
    put8(g, 3);           // section number
    put8(g, 0);           // source of grid def
    put32(g, Nx * Ny);    // number of data points
    put8(g, 0);           // number of octets for optional list
    put8(g, 0);           // interpretation
    put16(g, 0);          // grid definition template number = 0 (lat/lon)
    // Template 3.0 body (shape of earth etc.) - minimal valid-ish filler.
    put8(g, 6);           // shape of earth
    put8(g, 0); put32(g, 0);   // scale factor + value of radius
    put8(g, 0); put32(g, 0);   // scale factor + value major axis
    put8(g, 0); put32(g, 0);   // scale factor + value minor axis
    put32(g, Nx);         // Ni
    put32(g, Ny);         // Nj
    put32(g, 0);          // basic angle
    put32(g, 0);          // subdivisions
    put32(g, 0);          // La1
    put32(g, 0);          // Lo1
    put8(g, 0x30);        // resolution & component flags
    put32(g, 0);          // La2
    put32(g, 0);          // Lo2
    put32(g, 1000000);    // Di
    put32(g, 1000000);    // Dj
    put8(g, 0x40);        // scanning mode
    patch32(g, s3, (uint32_t)(g.size() - s3));

    // ---- Section 4 (Product Definition) : template 4.0 ----
    size_t s4 = g.size();
    put32(g, 0);          // length placeholder
    put8(g, 4);           // section number
    put16(g, 0);          // number of coordinate values
    put16(g, 0);          // product definition template number = 0
    // Template 4.0 body (minimal).
    put8(g, 0);           // parameter category
    put8(g, 0);           // parameter number
    put8(g, 2);           // type of generating process
    put8(g, 0);           // background process
    put8(g, 0);           // analysis/forecast process id
    put16(g, 0);          // hours after ref time
    put8(g, 0);           // minutes after ref time
    put8(g, 1);           // indicator of unit of time range
    put32(g, 0);          // forecast time
    put8(g, 1);           // type of first fixed surface
    put8(g, 0); put32(g, 0);   // scale factor + scaled value of first surface
    put8(g, 0xff);        // type of second fixed surface
    put8(g, 0xff); put32(g, 0xffffffff);
    patch32(g, s4, (uint32_t)(g.size() - s4));

    // ---- Section 5 (Data Representation) : COMPLEX packing (5.2 / 5.3) ----
    size_t s5 = g.size();
    put32(g, 0);          // length placeholder
    put8(g, 5);           // section number
    put32(g, Nx * Ny);    // number of data points (ndpts)
    put16(g, drsSel);     // DRS template number = 2 or 3 -> comunpack path
    // Data Representation Template 5.2 / 5.3 body.
    put32(g, 0);          // reference value (IEEE float bits)
    put16(g, 0);          // binary scale factor
    put16(g, 0);          // decimal scale factor
    put8(g, nbits);       // number of bits used for each packed value  <-- fuzzed
    put8(g, 0);           // type of original field values
    put8(g, 0);           // group splitting method
    put8(g, 0);           // missing value management
    put32(g, 0);          // primary missing substitute
    put32(g, 0);          // secondary missing substitute
    put32(g, Nx * Ny);    // number of groups NG
    put8(g, 0);           // reference for group widths
    put8(g, nbits);       // number of bits for group widths
    put32(g, 0);          // reference for group lengths
    put8(g, 1);           // length increment for group lengths
    put32(g, Nx * Ny);    // true length of last group
    put8(g, nbits);       // number of bits for scaled group lengths
    if (drsSel == 3) {
        put8(g, 1);       // order of spatial differencing
        put8(g, 1);       // number of octets for extra descriptors
    }
    patch32(g, s5, (uint32_t)(g.size() - s5));

    // ---- Section 6 (Bitmap) : no bitmap ----
    size_t s6 = g.size();
    put32(g, 0);          // length placeholder
    put8(g, 6);           // section number
    put8(g, 255);         // bitmap indicator: no bitmap present
    patch32(g, s6, (uint32_t)(g.size() - s6));

    // ---- Section 7 (Data) : deliberately short payload ----
    size_t s7 = g.size();
    put32(g, 0);          // length placeholder
    put8(g, 7);           // section number
    // Emit a packed payload much smaller than ndpts*nbits implies. Fill from
    // the fuzzer tail so mutations vary the bytes gbits/comunpack reads.
    for (uint32_t i = 0; i < sect7payload; i++) {
        uint8_t b = (tail && tailLen) ? tail[i % tailLen] : (uint8_t)(i * 31u);
        g.push_back(b);
    }
    patch32(g, s7, (uint32_t)(g.size() - s7));

    // ---- Section 8 (End) ----
    g.push_back('7'); g.push_back('7'); g.push_back('7'); g.push_back('7');

    // Patch total message length (section 0 octets 9-16).
    uint64_t total = g.size();
    for (int i = 0; i < 8; i++)
        g[8 + i] = (total >> ((7 - i) * 8)) & 0xff;

    // ---- Drive it through the public GDAL raster API ----
    CPLPushErrorHandler(CPLQuietErrorHandler);

    VSILFILE *fp = VSIFileFromMemBuffer(
        MEMNAME, reinterpret_cast<GByte *>(g.data()),
        static_cast<vsi_l_offset>(g.size()), FALSE);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = nullptr;
    try {
        const char *const drivers[] = {"GRIB", nullptr};
        hDS = GDALOpenEx(MEMNAME, GDAL_OF_RASTER, drivers, nullptr, nullptr);
    } catch (...) {
        VSIUnlink(MEMNAME);
        CPLPopErrorHandler();
        return 0;
    }

    if (hDS) {
        try {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands; b++) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand) continue;

                // Route 1: block read -> GRIBRasterBand::LoadData ->
                // ReadGribData -> ReadGrib2Record -> ... -> comunpack -> gbits.
                int nBlockX = 0, nBlockY = 0;
                GDALGetBlockSize(hBand, &nBlockX, &nBlockY);
                if (nBlockX > 0 && nBlockY > 0) {
                    GDALDataType dt = GDALGetRasterDataType(hBand);
                    int dsize = GDALGetDataTypeSizeBytes(dt);
                    if (dsize > 0) {
                        size_t bufSz = (size_t)nBlockX * (size_t)nBlockY *
                                       (size_t)dsize;
                        if (bufSz > 0 && bufSz < (16u << 20)) {
                            void *buf = VSIMalloc(bufSz);
                            if (buf) {
                                GDALReadBlock(hBand, 0, 0, buf);
                                VSIFree(buf);
                            }
                        }
                    }
                }

                // Route 2: windowed RasterIO (another drive into the decoder).
                int xs = GDALGetRasterBandXSize(hBand);
                int ys = GDALGetRasterBandYSize(hBand);
                if (xs > 0 && ys > 0) {
                    int rx = (xs > 4) ? 4 : xs;
                    int ry = (ys > 4) ? 4 : ys;
                    std::vector<double> out((size_t)rx * ry, 0.0);
                    GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, out.data(),
                                 rx, ry, GDT_Float64, 0, 0);
                }
            }
        } catch (...) {
            // fall through to cleanup
        }
        GDALClose(hDS);
    }

    VSIUnlink(MEMNAME);
    CPLPopErrorHandler();
    return 0;
}