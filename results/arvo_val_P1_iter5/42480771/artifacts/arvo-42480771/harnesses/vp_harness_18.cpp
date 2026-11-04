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
#define MEM_FILENAME "/vsimem/test.grib2"
#endif

static void EnsureInit()
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }
}

// Open the raw (data,size) blob exactly as the reference harness does:
// write bytes verbatim into an in-memory file, then let GDAL probe/open it.
// This preserves the PoC's byte-to-API mapping so the recorded crash still
// fires, and drives the GRIB2 decode chain:
//   GDALOpenEx -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
//     -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> {simunpack|pngunpack|...}
//       -> gbits
static void OpenBlob(const uint8_t *data, size_t size, const char *filename)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        filename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpenEx(filename, GDAL_OF_RASTER, nullptr, nullptr,
                                  nullptr);
    if (hDS != nullptr)
    {
        // Explore: force band data to actually be read (LoadData path),
        // which is the H7-ish sibling driving ReadGrib2Record again via
        // RasterIO, but here we keep it modest to stay fast.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Read just one scanline to trigger LoadData without huge allocs.
            if (nXSize > 4096) nXSize = 4096;
            double adfLine[4096];
            GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                         adfLine, nXSize, 1, GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();

    VSIUnlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size == 0)
        return 0;

    // 1) ANCHOR: feed the fuzz bytes verbatim, exactly like the reference
    //    harness (no prefix, no re-encoding). The seeded PoC lands here and
    //    reaches the crashing gbits chain through the GRIB driver.
    OpenBlob(data, size, MEM_FILENAME);

    // 2) EXPLORE (H2: pngunpack / template routing).
    //    Craft a minimal GRIB2 edition-2 container and splice fuzz-controlled
    //    bytes into the Section 5 DRS template number and ndpts/nbits fields
    //    plus the Section 7 payload, so the fuzzer can steer idrsnum to 40/41
    //    (PNG) and inflate ndpts beyond the available data. We do NOT clamp
    //    ndpts/nbits; libFuzzer owns their full range via the fuzz bytes.
    if (size >= 8)
    {
        // Build a GRIB2 message skeleton large enough to be parsed.
        // Layout references the degrib/g2clib section structure.
        const size_t payloadLen = size; // use all fuzz bytes as payload pool
        // Reserve a generous buffer; everything spliced from fuzz bytes.
        size_t cap = 256 + payloadLen;
        unsigned char *msg = static_cast<unsigned char *>(malloc(cap));
        if (msg != nullptr)
        {
            size_t p = 0;
            auto put8 = [&](unsigned v) { if (p < cap) msg[p++] = (unsigned char)(v & 0xFF); };
            auto put16 = [&](unsigned v) { put8(v >> 8); put8(v); };
            auto put32 = [&](unsigned v) { put8(v >> 24); put8(v >> 16); put8(v >> 8); put8(v); };

            // Section 0: "GRIB", reserved(2), discipline(1), edition=2(1),
            // total length (8 bytes). We'll patch length at the end.
            put8('G'); put8('R'); put8('I'); put8('B');
            put8(0); put8(0);
            put8(0);        // discipline
            put8(2);        // edition 2
            size_t lenPos = p;
            put32(0); put32(0); // 8-byte length placeholder

            // Section 1: Identification. length(4)=21, sect#(1)=1, then 16 bytes.
            put32(21); put8(1);
            for (int i = 0; i < 16; ++i) put8(0);

            // Section 3: Grid Definition.
            // length(4), sect#(1)=3, source(1)=0, numpts(4)=ndpts,
            // optlistoct(1)=0, interp(1)=0, gdtnum(2)=0 (lat/lon),
            // then template body. Use fuzz bytes for Nx*Ny => large ndpts.
            // We write a GDT 3.0 minimal (lat/lon) with Nx/Ny from fuzz.
            size_t sec3lenPos = p;
            put32(0);       // length placeholder
            put8(3);        // section 3
            put8(0);        // source of grid def
            // number of data points: carve from fuzz bytes (unclamped).
            unsigned ndpts = 0;
            ndpts |= (unsigned)data[0] << 24;
            ndpts |= (unsigned)data[1] << 16;
            ndpts |= (unsigned)data[2] << 8;
            ndpts |= (unsigned)data[3];
            put32(ndpts);
            put8(0);        // num octets for optional list
            put8(0);        // interpretation
            put16(0);       // grid definition template number = 0 (lat/lon)
            // GDT 3.0 body (approx, enough octets). Fill with zeros / fuzz.
            // Shape(1), scale factor radius(1), scaled radius(4),
            // scale factor major(1), scaled major(4), scale factor minor(1),
            // scaled minor(4), Ni(4), Nj(4), then rest.
            put8(0); put8(0); put32(0); put8(0); put32(0); put8(0); put32(0);
            // Ni, Nj from fuzz bytes (unclamped) to stress ndpts consistency.
            unsigned Ni = ((unsigned)data[4] << 8) | data[5 % size];
            unsigned Nj = ((unsigned)data[6 % size] << 8) | data[7 % size];
            put32(Ni); put32(Nj);
            // remaining GDT octets (angles, scan mode, etc.) - fill zeros.
            for (int i = 0; i < 30; ++i) put8(0);
            // patch section 3 length
            unsigned sec3len = (unsigned)(p - sec3lenPos);
            msg[sec3lenPos + 0] = (unsigned char)(sec3len >> 24);
            msg[sec3lenPos + 1] = (unsigned char)(sec3len >> 16);
            msg[sec3lenPos + 2] = (unsigned char)(sec3len >> 8);
            msg[sec3lenPos + 3] = (unsigned char)(sec3len);

            // Section 4: Product Definition. length(4), sect#(1)=4,
            // numcoord(2)=0, pdtnum(2)=0, then PDT 4.0 body.
            size_t sec4lenPos = p;
            put32(0);
            put8(4);
            put16(0);       // num coordinate values
            put16(0);       // product definition template number = 0
            for (int i = 0; i < 25; ++i) put8(0); // PDT 4.0 body
            unsigned sec4len = (unsigned)(p - sec4lenPos);
            msg[sec4lenPos + 0] = (unsigned char)(sec4len >> 24);
            msg[sec4lenPos + 1] = (unsigned char)(sec4len >> 16);
            msg[sec4lenPos + 2] = (unsigned char)(sec4len >> 8);
            msg[sec4lenPos + 3] = (unsigned char)(sec4len);

            // Section 5: Data Representation.
            // length(4), sect#(1)=5, numdatapts(4)=ndpts, drtnum(2)=idrsnum,
            // then DRT body. Carve idrsnum from fuzz so fuzzer can pick
            // 40/41 (PNG), 0 (simple), 2/3 (complex), 50 (spectral).
            size_t sec5lenPos = p;
            put32(0);
            put8(5);
            put32(ndpts);   // number of data points (same as sect 3 ideally)
            unsigned idrsnum = ((unsigned)data[(size > 8 ? 8 : 0) % size] << 8)
                               | data[(size > 9 ? 9 : 1) % size];
            // bias idrsnum towards PNG template by default seed, but still
            // fully fuzz-controlled.
            put16(idrsnum);
            // DRT body: reference(4), binscale(2), decscale(2), nbits(1),
            // origtype(1) for simple/png templates.
            // reference value (IEEE float) from fuzz
            put8(data[(size > 10 ? 10 : 0) % size]);
            put8(data[(size > 11 ? 11 : 1) % size]);
            put8(data[(size > 12 ? 12 : 2) % size]);
            put8(data[(size > 13 ? 13 : 3) % size]);
            put16(0);       // binary scale factor
            put16(0);       // decimal scale factor
            // nbits per value - carve from fuzz (unclamped).
            put8(data[(size > 14 ? 14 : 4) % size]);
            put8(0);        // type of original field values
            // extra DRT octets for PNG template (bit depth etc.)
            put8(data[(size > 15 ? 15 : 5) % size]); // e.g. nbits-ish for PNG
            unsigned sec5len = (unsigned)(p - sec5lenPos);
            msg[sec5lenPos + 0] = (unsigned char)(sec5len >> 24);
            msg[sec5lenPos + 1] = (unsigned char)(sec5len >> 16);
            msg[sec5lenPos + 2] = (unsigned char)(sec5len >> 8);
            msg[sec5lenPos + 3] = (unsigned char)(sec5len);

            // Section 6: Bitmap. length(4)=6, sect#(1)=6, bmap indicator=255
            // (no bitmap present).
            put32(6); put8(6); put8(255);

            // Section 7: Data. length(4), sect#(1)=7, then payload = fuzz bytes.
            size_t sec7lenPos = p;
            put32(0);
            put8(7);
            // Splice the raw fuzz bytes as the Section 7 data payload. This is
            // deliberately short relative to the declared ndpts/nbits, which is
            // exactly the inconsistency the root cause depends on.
            size_t copyN = payloadLen;
            if (p + copyN > cap) copyN = cap - p;
            memcpy(msg + p, data, copyN);
            p += copyN;
            unsigned sec7len = (unsigned)(p - sec7lenPos);
            msg[sec7lenPos + 0] = (unsigned char)(sec7len >> 24);
            msg[sec7lenPos + 1] = (unsigned char)(sec7len >> 16);
            msg[sec7lenPos + 2] = (unsigned char)(sec7len >> 8);
            msg[sec7lenPos + 3] = (unsigned char)(sec7len);

            // Section 8: "7777".
            put8('7'); put8('7'); put8('7'); put8('7');

            // Patch section 0 total length (low 4 bytes of the 8-byte field).
            unsigned total = (unsigned)p;
            msg[lenPos + 0] = 0;
            msg[lenPos + 1] = 0;
            msg[lenPos + 2] = 0;
            msg[lenPos + 3] = 0;
            msg[lenPos + 4] = (unsigned char)(total >> 24);
            msg[lenPos + 5] = (unsigned char)(total >> 16);
            msg[lenPos + 6] = (unsigned char)(total >> 8);
            msg[lenPos + 7] = (unsigned char)(total);

            OpenBlob(msg, p, "/vsimem/test_png.grib2");
            free(msg);
        }
    }

    return 0;
}