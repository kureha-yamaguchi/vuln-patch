#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/gribtest"
#endif

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Open a blob with GDAL the same way the reference harness feeds bytes:
// raw bytes -> memory file -> GDALOpenEx. No re-encoding, no length prefix.
static void OpenBlob(const char *name, const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        name, reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)), len, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpenEx(name, GDAL_OF_RASTER, nullptr, nullptr, nullptr);
    if (hDS)
        GDALClose(hDS);
    CPLPopErrorHandler();

    VSIUnlink(name);
}

// --- helpers to build a GRIB2 PNG-DRS variant around the fuzz bytes ---

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}

static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ANCHOR: feed the raw PoC bytes to the GRIB driver exactly as the
    // reference harness would (bytes -> mem file -> open). This re-finds the
    // recorded crash and keeps the PoC a valid seed.
    OpenBlob(MEM_FILENAME, data, size);

    // EXPLORE (H2): build a GRIB2 edition-2 container selecting DRS template 40
    // (PNG packing, idrsnum==40) with a large grid (big ndpts) and a crafted
    // Section 7 payload, so g2_unpack7 routes into pngunpack and gbits reads
    // ndpts/nbits worth of bits off the end of the Section 7 buffer.
    //
    // Fuzzer controls: Nx, Ny (ndpts), nbits, and the PNG/Section7 payload.
    if (size >= 8)
    {
        // Carve controlling fields explicitly from the fuzz bytes; give the
        // fuzzer the whole range (no clamping to "safe" values).
        uint32_t nx = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                      ((uint32_t)data[2] << 8) | (uint32_t)data[3];
        uint32_t ny = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                      ((uint32_t)data[6] << 8) | (uint32_t)data[7];
        uint8_t nbits = (size >= 9) ? data[8] : 8;

        const uint8_t *payload = (size > 9) ? data + 9 : data;
        size_t payloadLen = (size > 9) ? size - 9 : 0;
        if (payloadLen > 1024) payloadLen = 1024;

        // Section lengths.
        const uint32_t len3 = 72;             // Section 3 (grid def template 3.0)
        const uint32_t len4 = 34;             // Section 4 (product def template 4.0)
        const uint32_t len5 = 21;             // Section 5 (DRS template 5.40)
        const uint32_t len6 = 6;              // Section 6 (no bitmap)
        const uint32_t len7 = 5 + (uint32_t)payloadLen;  // Section 7

        const uint32_t len0 = 16;             // Section 0
        const uint32_t len1 = 21;             // Section 1
        const uint32_t end  = 4;              // "7777"

        uint32_t total = len0 + len1 + len3 + len4 + len5 + len6 + len7 + end;

        unsigned char *msg = (unsigned char *)CPLMalloc(total);
        memset(msg, 0, total);
        uint32_t off = 0;

        // ---- Section 0 (Indicator) ----
        msg[off + 0] = 'G';
        msg[off + 1] = 'R';
        msg[off + 2] = 'I';
        msg[off + 3] = 'B';
        msg[off + 4] = 0;              // reserved
        msg[off + 5] = 0;              // reserved
        msg[off + 6] = 0;              // discipline
        msg[off + 7] = 2;             // edition 2
        put_u32(msg + off + 8, 0);    // total length (upper 32 bits)
        put_u32(msg + off + 12, total);
        off += len0;

        // ---- Section 1 (Identification) ----
        put_u32(msg + off + 0, len1);
        msg[off + 4] = 1;             // section number
        off += len1;

        // ---- Section 3 (Grid Definition) ----
        {
            uint32_t s = off;
            put_u32(msg + s + 0, len3);
            msg[s + 4] = 3;           // section number
            msg[s + 5] = 0;           // source of grid def
            put_u32(msg + s + 6, nx * ny); // number of data points
            msg[s + 10] = 0;          // num octets for optional list
            msg[s + 11] = 0;          // interpretation
            put_u16(msg + s + 12, 0); // grid def template number = 0 (lat/lon)
            put_u32(msg + s + 30, nx);
            put_u32(msg + s + 34, ny);
            off += len3;
        }

        // ---- Section 4 (Product Definition) ----
        {
            uint32_t s = off;
            put_u32(msg + s + 0, len4);
            msg[s + 4] = 4;           // section number
            put_u16(msg + s + 5, 0);  // number of coord values
            put_u16(msg + s + 7, 0);  // product def template number = 0
            off += len4;
        }

        // ---- Section 5 (Data Representation) template 5.40 (PNG) ----
        {
            uint32_t s = off;
            put_u32(msg + s + 0, len5);
            msg[s + 4] = 5;           // section number
            put_u32(msg + s + 5, nx * ny); // number of data points
            put_u16(msg + s + 9, 40); // DRS template number = 40 (PNG)
            // DRT 5.40 fields:
            put_u32(msg + s + 11, 0); // reference value (IEEE)
            put_u16(msg + s + 15, 0); // binary scale factor
            put_u16(msg + s + 17, 0); // decimal scale factor
            msg[s + 19] = nbits;      // number of bits per value (nbits)
            msg[s + 20] = 0;          // type of original field values
            off += len5;
        }

        // ---- Section 6 (Bit-Map) no bitmap ----
        {
            uint32_t s = off;
            put_u32(msg + s + 0, len6);
            msg[s + 4] = 6;           // section number
            msg[s + 5] = 255;         // no bitmap
            off += len6;
        }

        // ---- Section 7 (Data) with crafted PNG payload ----
        {
            uint32_t s = off;
            put_u32(msg + s + 0, len7);
            msg[s + 4] = 7;           // section number
            if (payloadLen)
                memcpy(msg + s + 5, payload, payloadLen);
            off += len7;
        }

        // ---- End section "7777" ----
        msg[off + 0] = '7';
        msg[off + 1] = '7';
        msg[off + 2] = '7';
        msg[off + 3] = '7';
        off += end;

        OpenBlob("/vsimem/gribtest_png", msg, total);

        CPLFree(msg);
    }

    return 0;
}