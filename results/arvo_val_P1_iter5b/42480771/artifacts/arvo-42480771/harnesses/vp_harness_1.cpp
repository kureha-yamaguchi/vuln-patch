/******************************************************************************
 * H2 harness: g2_unpack7 via DRS template 5.50 / 5.51 (spectral simple/complex)
 *
 * Root cause: the GRIB2 unpack routines trust ndpts (grid point count from
 * section 3) and nbits (bit depth from the DRS template) and assume the packed
 * section-7 data holds at least ndpts*nbits bits. gbits then walks past the end
 * of the allocated message buffer when section 7 is short.
 *
 * This harness drives GDALOpenEx (via the GRIB driver) with a GRIB2 container
 * we build in-harness that selects DRS template number 50 or 51 (the spectral
 * branches of g2_unpack7, which call simunpack(...,ndpts-1,...) / reach gbits
 * through specunpack) instead of the PoC's template 0. The fuzzer owns the Nx,
 * Ny (-> ndpts) and nbits fields and the raw section-7 length, so it can make
 * ndpts*nbits exceed the available section-7 bytes along a different DRT
 * selector than the PoC's.
 *
 * The anchor bytes->API mapping of the reference harness is preserved: the
 * whole fuzz buffer (lightly re-dialected into a GRIB2 message) is handed to
 * the GDAL open path exactly as a file would be, with no length prefix or
 * re-encoding.
 ******************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include "gdal.h"
#include "gdal_priv.h"

#include <cstring>
#include <vector>

#define MEM_FILENAME "/vsimem/grib_h2_test"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

// -- big-endian store helpers ------------------------------------------------
static void put8(std::vector<uint8_t> &v, uint8_t x) { v.push_back(x); }
static void put16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)(x));
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x >> 24));
    v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)(x));
}

static void EnsureInit() {
    static bool inited = false;
    if (!inited) {
        inited = true;
        GDALAllRegister();
        CPLSetConfigOption("CPL_DEBUG", "OFF");
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    EnsureInit();

    // If the input already looks like a GRIB message, pass it through
    // untouched so the recorded PoC (which starts with "GRIB") still drives the
    // same parse path directly. Otherwise, carve controlling fields from the
    // fuzz bytes and synthesise a GRIB2/DRT-5.50-or-5.51 container around a raw
    // payload, so the fuzzer starts inside the spectral dialect.
    std::vector<uint8_t> msg;

    bool passthrough = (size >= 4 && data[0] == 'G' && data[1] == 'R' &&
                        data[2] == 'I' && data[3] == 'B');

    if (passthrough) {
        msg.assign(data, data + size);
    } else {
        if (size < 8) return 0;

        // Carve controlling fields the root cause depends on. Give libFuzzer
        // the whole range of each -- do NOT clamp to "safe" values.
        size_t off = 0;
        uint16_t nx = (uint16_t)((data[off] << 8) | data[off + 1]); off += 2;
        uint16_t ny = (uint16_t)((data[off] << 8) | data[off + 1]); off += 2;
        uint8_t nbits = data[off++];          // DRS template 5.x bit depth
        uint8_t drtsel = data[off++];          // choose 50 vs 51
        // Section 7 data payload: whatever bytes remain. The fuzzer controls
        // how short this is relative to ndpts*nbits -> this is the overflow
        // lever.
        const uint8_t *payload = data + off;
        size_t payloadLen = size - off;

        g2int_like_nx = 0; // (no-op, keeps intent clear)

        uint16_t tmplNum = (drtsel & 1) ? 51 : 50;

        // --- Section 0: Indicator (16 octets) ---
        msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
        put16(msg, 0);          // reserved
        put8(msg, 0);           // discipline
        put8(msg, 2);           // edition 2
        put32(msg, 0);          // total length (filled in later, high 32 = 0)
        // total length low 32 placeholder:
        size_t totalLenPos = msg.size();
        put32(msg, 0);

        // --- Section 1: Identification (21 octets) ---
        {
            std::vector<uint8_t> s;
            put32(s, 0);        // length placeholder
            put8(s, 1);         // section number
            put16(s, 7);        // centre
            put16(s, 0);        // subcentre
            put8(s, 2);         // master tables version
            put8(s, 1);         // local tables version
            put8(s, 1);         // significance of reference time
            put16(s, 2018);     // year
            put8(s, 6);         // month
            put8(s, 20);        // day
            put8(s, 6);         // hour
            put8(s, 0);         // minute
            put8(s, 0);         // second
            put8(s, 0);         // production status
            put8(s, 1);         // type of data
            uint32_t L = (uint32_t)s.size();
            s[0] = (uint8_t)(L >> 24); s[1] = (uint8_t)(L >> 16);
            s[2] = (uint8_t)(L >> 8);  s[3] = (uint8_t)(L);
            msg.insert(msg.end(), s.begin(), s.end());
        }

        // --- Section 3: Grid Definition (template 3.0, lat/lon) ---
        // ndpts (Nx*Ny) is the key controlled quantity.
        {
            std::vector<uint8_t> s;
            put32(s, 0);                 // length placeholder
            put8(s, 3);                  // section number
            put8(s, 0);                  // source of grid definition
            put32(s, (uint32_t)nx * (uint32_t)ny); // number of data points
            put8(s, 0);                  // number of octets for optional list
            put8(s, 0);                  // interpretation of optional list
            put16(s, 0);                 // grid definition template number 3.0
            // Template 3.0 body (lat/lon). Fill a plausible but minimal body.
            put8(s, 6);                  // shape of earth
            put8(s, 0); put32(s, 0);     // scale factor / value radius
            put8(s, 0); put32(s, 0);     // scale factor / value major axis
            put8(s, 0); put32(s, 0);     // scale factor / value minor axis
            put32(s, nx);                // Ni
            put32(s, ny);                // Nj
            put32(s, 0);                 // basic angle
            put32(s, 0);                 // subdivisions
            put32(s, 0);                 // La1
            put32(s, 0);                 // Lo1
            put8(s, 0x30);               // resolution/component flags
            put32(s, 0);                 // La2
            put32(s, 0);                 // Lo2
            put32(s, 1);                 // Di
            put32(s, 1);                 // Dj
            put8(s, 0);                  // scanning mode
            uint32_t L = (uint32_t)s.size();
            s[0] = (uint8_t)(L >> 24); s[1] = (uint8_t)(L >> 16);
            s[2] = (uint8_t)(L >> 8);  s[3] = (uint8_t)(L);
            msg.insert(msg.end(), s.begin(), s.end());
        }

        // --- Section 4: Product Definition (template 4.0) ---
        {
            std::vector<uint8_t> s;
            put32(s, 0);                 // length placeholder
            put8(s, 4);                  // section number
            put16(s, 0);                 // number of coordinate values
            put16(s, 0);                 // product definition template number 4.0
            // Template 4.0 body (minimal).
            put8(s, 0);   // parameter category
            put8(s, 0);   // parameter number
            put8(s, 2);   // type of generating process
            put8(s, 0);   // background process
            put8(s, 0);   // analysis/forecast process id
            put16(s, 0);  // hours after reference time
            put8(s, 0);   // minutes after reference time
            put8(s, 1);   // indicator of unit of time range
            put32(s, 0);  // forecast time
            put8(s, 1);   // type of first fixed surface
            put8(s, 0);   // scale factor of first fixed surface
            put32(s, 0);  // scaled value of first fixed surface
            put8(s, 0xFF); // type of second fixed surface
            put8(s, 0);   // scale factor of second fixed surface
            put32(s, 0);  // scaled value of second fixed surface
            uint32_t L = (uint32_t)s.size();
            s[0] = (uint8_t)(L >> 24); s[1] = (uint8_t)(L >> 16);
            s[2] = (uint8_t)(L >> 8);  s[3] = (uint8_t)(L);
            msg.insert(msg.end(), s.begin(), s.end());
        }

        // --- Section 5: Data Representation (template 5.50 / 5.51) ---
        // nbits lives in idrstmpl[3]; both spectral branches eventually read
        // nbits bits per point through gbits.
        {
            std::vector<uint8_t> s;
            put32(s, 0);                           // length placeholder
            put8(s, 5);                            // section number
            put32(s, (uint32_t)nx * (uint32_t)ny); // number of data points (ndpts)
            put16(s, tmplNum);                     // DRT number: 50 or 51
            // Template body shared by 5.50/5.51 begins like 5.0:
            put32(s, 0);          // reference value (IEEE float)
            put16(s, 0);          // binary scale factor
            put16(s, 0);          // decimal scale factor
            put8(s, nbits);       // number of bits used (idrstmpl[3])
            put8(s, 0);           // type of original field values
            if (tmplNum == 50) {
                // 5.50: + real part of (0,0) coefficient (IEEE float)
                put32(s, 0);
            } else {
                // 5.51 spectral complex: a few extra template entries.
                put16(s, 0);      // P - Laplacian scaling factor
                put16(s, 0);      // JS
                put16(s, 0);      // KS
                put16(s, 0);      // MS
                put8(s, 0);       // Ts count? keep minimal
                put8(s, 1);       // precision of unpacked subset
            }
            uint32_t L = (uint32_t)s.size();
            s[0] = (uint8_t)(L >> 24); s[1] = (uint8_t)(L >> 16);
            s[2] = (uint8_t)(L >> 8);  s[3] = (uint8_t)(L);
            msg.insert(msg.end(), s.begin(), s.end());
        }

        // --- Section 6: Bit-Map (no bitmap) ---
        {
            std::vector<uint8_t> s;
            put32(s, 0);          // length placeholder
            put8(s, 6);           // section number
            put8(s, 255);         // bit-map indicator = none
            uint32_t L = (uint32_t)s.size();
            s[0] = (uint8_t)(L >> 24); s[1] = (uint8_t)(L >> 16);
            s[2] = (uint8_t)(L >> 8);  s[3] = (uint8_t)(L);
            msg.insert(msg.end(), s.begin(), s.end());
        }

        // --- Section 7: Data (deliberately short vs ndpts*nbits) ---
        {
            std::vector<uint8_t> s;
            put32(s, 0);          // length placeholder
            put8(s, 7);           // section number
            s.insert(s.end(), payload, payload + payloadLen);
            uint32_t L = (uint32_t)s.size();
            s[0] = (uint8_t)(L >> 24); s[1] = (uint8_t)(L >> 16);
            s[2] = (uint8_t)(L >> 8);  s[3] = (uint8_t)(L);
            msg.insert(msg.end(), s.begin(), s.end());
        }

        // --- Section 8: End ---
        msg.push_back('7'); msg.push_back('7');
        msg.push_back('7'); msg.push_back('7');

        // Patch total length (low 32 bits) in section 0.
        uint32_t total = (uint32_t)msg.size();
        msg[totalLenPos + 0] = (uint8_t)(total >> 24);
        msg[totalLenPos + 1] = (uint8_t)(total >> 16);
        msg[totalLenPos + 2] = (uint8_t)(total >> 8);
        msg[totalLenPos + 3] = (uint8_t)(total);
    }

    if (msg.empty()) return 0;

    // Hand the bytes to GDAL exactly as a file would be presented (anchor
    // mapping preserved: no length prefix, no re-encoding).
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(msg.data())),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (fp) VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  allowed, nullptr, nullptr);
    if (hDS) {
        // Touching a band forces LoadData -> ReadGribData -> ReadGrib2Record ->
        // unpk_g2ncep -> g2_getfld -> g2_unpack7 for drivers that defer work.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b) {
            GDALRasterBandH hB = GDALGetRasterBand(hDS, b);
            if (!hB) continue;
            int nXSize = GDALGetRasterBandXSize(hB);
            int nYSize = GDALGetRasterBandYSize(hB);
            if (nXSize > 0 && nYSize > 0 && nXSize <= 256 && nYSize <= 256) {
                std::vector<double> buf((size_t)nXSize);
                GDALRasterIO(hB, GF_Read, 0, 0, nXSize, 1, buf.data(),
                             nXSize, 1, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}