#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grib2"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static void open_blob(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)),
        len, FALSE);
    if( fp )
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if( hDS )
    {
        // Exercise the band read path (LoadData -> ReadGribData -> ... -> gbits),
        // the sibling caller of ReadGribData, for each band.
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);
        for( int b = 1; b <= nBands; ++b )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if( !hBand )
                continue;
            if( nXSize > 0 && nYSize > 0 )
            {
                int nReadX = nXSize > 64 ? 64 : nXSize;
                int nReadY = nYSize > 64 ? 64 : nYSize;
                double buf2[64 * 64];
                GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                             buf2, nReadX, nReadY, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if( !inited )
    {
        GDALAllRegister();
        inited = true;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ANCHOR: feed the raw PoC bytes to GDALOpen exactly as-is.
    // This replays the recorded simple-packing (idrsnum==0) crash path.
    open_blob(data, size);
    VSIUnlink(MEM_FILENAME);

    // EXPLORE (H2: pngunpack): build a GRIB2 container that selects
    // DRS template 5.40 / 5.41 (PNG packing) with a large ndpts, splicing
    // fuzz bytes into the Section 7 payload and template count fields.
    // We only do this if there is enough material to carve from.
    if( size >= 16 )
    {
        // Carve controlling fields from the fuzz input.
        // nbits (idrstmpl[3]) and ndpts-driving grid dimensions come from
        // the fuzz bytes; do NOT clamp them to "safe" values.
        uint32_t nx = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        uint32_t ny = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                      ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
        uint8_t  nbits = data[8];
        uint8_t  pngtmpl = (data[9] & 1) ? 41 : 40; // DRT 5.40 or 5.41

        // Remaining bytes become the (bogus / truncated) Section 7 payload.
        const uint8_t *payload = data + 10;
        size_t payload_len = size - 10;
        if( payload_len > 256 ) payload_len = 256;

        unsigned char msg[1024];
        size_t p = 0;

        auto put1 = [&](unsigned v){ msg[p++] = (unsigned char)(v & 0xff); };
        auto put2 = [&](unsigned v){ put1(v >> 8); put1(v); };
        auto put4 = [&](uint32_t v){ put1(v >> 24); put1(v >> 16);
                                     put1(v >> 8);  put1(v); };

        // --- Section 0 (Indicator) : 16 bytes ---
        put1('G'); put1('R'); put1('I'); put1('B');
        put2(0);          // reserved
        put1(0);          // discipline
        put1(2);          // edition 2
        size_t secLenPos0 = p;
        // total length placeholder (8 bytes)
        for(int i=0;i<8;i++) put1(0);

        // --- Section 1 (Identification) : length 21 ---
        {
            size_t s = p;
            put4(21); put1(1);     // len, secnum
            put2(0); put2(0);      // centre, subcentre
            put1(2);               // master tables version
            put1(1);               // local tables version
            put1(0);               // significance of ref time
            put2(2020); put1(1); put1(1); // year, month, day
            put1(0); put1(0); put1(0);    // hour, min, sec
            put1(0);               // production status
            put1(1);               // type of data
            (void)s;
        }

        // --- Section 3 (Grid Definition) : template 3.0, large Nx*Ny ---
        {
            size_t lenPos = p;
            put4(0);               // length placeholder
            put1(3);               // secnum
            put1(0);               // source of grid definition
            put4(nx * ny);         // number of data points (can overflow)
            put1(0);               // octets for optional list
            put1(0);               // interpretation of list
            put2(0);               // grid definition template number 3.0
            // GDT 3.0 body (reduced; many fields, fill zeros then Nx/Ny)
            put1(6);               // shape of earth
            put1(0); put4(0);      // scale factor/value radius
            put1(0); put4(0);      // scale factor/value major
            put1(0); put4(0);      // scale factor/value minor
            put4(nx);              // Ni (Nx)
            put4(ny);              // Nj (Ny)
            put4(0); put4(0);      // basic angle, subdivisions
            put4(0); put4(0); put1(0); // La1, Lo1, resolution
            put4(0); put4(0);      // La2, Lo2
            put4(0); put4(0);      // Di, Dj
            put1(0);               // scanning mode
            // patch section length
            uint32_t slen = (uint32_t)(p - lenPos);
            msg[lenPos]   = (slen >> 24) & 0xff;
            msg[lenPos+1] = (slen >> 16) & 0xff;
            msg[lenPos+2] = (slen >> 8) & 0xff;
            msg[lenPos+3] = slen & 0xff;
        }

        // --- Section 4 (Product Definition) : template 4.0 minimal ---
        {
            size_t lenPos = p;
            put4(0);               // length placeholder
            put1(4);               // secnum
            put2(0);               // number of coordinate values
            put2(0);               // product definition template number 4.0
            // PDT 4.0 body (fill a plausible number of zero octets)
            for(int i=0;i<25;i++) put1(0);
            uint32_t slen = (uint32_t)(p - lenPos);
            msg[lenPos]   = (slen >> 24) & 0xff;
            msg[lenPos+1] = (slen >> 16) & 0xff;
            msg[lenPos+2] = (slen >> 8) & 0xff;
            msg[lenPos+3] = slen & 0xff;
        }

        // --- Section 5 (Data Representation) : PNG template 5.40/5.41 ---
        {
            size_t lenPos = p;
            put4(0);               // length placeholder
            put1(5);               // secnum
            put4(nx * ny);         // number of data points (ndpts)
            put2(pngtmpl);         // data representation template number (40/41)
            // DRT 5.40 body: reference value (4), binary scale (2),
            // decimal scale (2), number of bits (1), type of original (1)
            put4(0);               // reference value (ieee)
            put2(0);               // binary scale factor
            put2(0);               // decimal scale factor
            put1(nbits);           // number of bits (per value) -- controlled
            put1(0);               // type of original field values
            // (5.41 has a bit-map indicator byte; include for compatibility)
            put1(0);
            uint32_t slen = (uint32_t)(p - lenPos);
            msg[lenPos]   = (slen >> 24) & 0xff;
            msg[lenPos+1] = (slen >> 16) & 0xff;
            msg[lenPos+2] = (slen >> 8) & 0xff;
            msg[lenPos+3] = slen & 0xff;
        }

        // --- Section 6 (Bit-Map) : no bitmap ---
        {
            size_t lenPos = p;
            put4(0);               // length placeholder
            put1(6);               // secnum
            put1(255);             // bitmap indicator: no bitmap
            uint32_t slen = (uint32_t)(p - lenPos);
            msg[lenPos]   = (slen >> 24) & 0xff;
            msg[lenPos+1] = (slen >> 16) & 0xff;
            msg[lenPos+2] = (slen >> 8) & 0xff;
            msg[lenPos+3] = slen & 0xff;
        }

        // --- Section 7 (Data) : small PNG/arbitrary payload from fuzz bytes ---
        {
            size_t lenPos = p;
            put4(0);               // length placeholder
            put1(7);               // secnum
            for( size_t i = 0; i < payload_len && p < sizeof(msg) - 8; ++i )
                put1(payload[i]);
            uint32_t slen = (uint32_t)(p - lenPos);
            msg[lenPos]   = (slen >> 24) & 0xff;
            msg[lenPos+1] = (slen >> 16) & 0xff;
            msg[lenPos+2] = (slen >> 8) & 0xff;
            msg[lenPos+3] = slen & 0xff;
        }

        // --- Section 8 (End) : "7777" ---
        put1('7'); put1('7'); put1('7'); put1('7');

        // Patch total message length (Section 0, 8-byte field).
        uint64_t total = p;
        for( int i = 0; i < 8; ++i )
            msg[secLenPos0 + i] = (unsigned char)((total >> (8 * (7 - i))) & 0xff);

        open_blob(msg, p);
        VSIUnlink(MEM_FILENAME);
    }

    CPLPopErrorHandler();
    return 0;
}