#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// H4: g2_unpack4 (Product Definition Section) is another gbits caller.
// Route: GDALOpen(filename) on a GRIB2 file with a SHORT section 4, whose
// PDS template number advertises more entries than the section bytes cover.
// g2_getfld -> g2_unpack4 -> gbits reads past the message buffer.
//
// We build a minimal GRIB2 container in the harness (fixed magic/version so
// the GRIB driver takes the right branch) and splice fuzz bytes into the
// fields that control section 4 (PDS template number and section length),
// then feed it through the public GDALOpenEx API (the anchored crash path).

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_NUM_THREADS", "1");
        inited = true;
    }
}

// append a big-endian unsigned integer of nbytes width
static void put_be(unsigned char *p, uint64_t v, int nbytes)
{
    for( int i = nbytes - 1; i >= 0; --i )
    {
        p[i] = (unsigned char)(v & 0xFF);
        v >>= 8;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve the controlling fields for section 4 from the fuzz bytes.
    // Give libFuzzer the full range of these; do not clamp to "safe".
    //   pdsTmplNum : product definition template number (section 4 octets 8-9)
    //   sec4Len    : advertised length of section 4 (section 4 octets 1-4)
    //   ndpts      : number of data points (section 3 / section 5)
    //   nbits      : bits per value (section 5 DRT 5.0 entry)
    uint16_t pdsTmplNum = 0;
    uint16_t sec4Len = 0;
    uint32_t ndpts = 1;
    uint8_t nbits = 8;
    size_t off = 0;
    if( size >= 2 ) { pdsTmplNum = (uint16_t)((data[0] << 8) | data[1]); off += 2; }
    if( size >= 4 ) { sec4Len = (uint16_t)((data[2] << 8) | data[3]); off += 2; }
    if( size >= 8 ) { ndpts = (uint32_t)((data[4] << 24) | (data[5] << 16) |
                                         (data[6] << 8) | data[7]); off += 4; }
    if( size >= 9 ) { nbits = data[8]; off += 1; }

    const uint8_t *tail = (size > off) ? data + off : data;
    size_t tailLen = (size > off) ? size - off : 0;

    // ---- Build a GRIB2 message ------------------------------------------
    // Layout:
    //  Section 0 (16 bytes): "GRIB" + reserved + discipline + edition(2) + totallen(8)
    //  Section 1 (variable): identification
    //  Section 3 (variable): grid definition (template 3.0)
    //  Section 4 (variable): product definition -- fuzzed length/template
    //  Section 5 (variable): data representation (template 5.0, simple)
    //  Section 6 (6 bytes) : no bitmap
    //  Section 7 (variable): data
    //  "7777"

    unsigned char msg[4096];
    size_t pos = 0;

    // --- Section 0 ---
    memcpy(msg + pos, "GRIB", 4); pos += 4;
    msg[pos++] = 0x00;            // reserved
    msg[pos++] = 0x00;            // reserved
    msg[pos++] = 0x00;            // discipline = meteorological
    msg[pos++] = 0x02;            // edition = 2
    size_t totalLenPos = pos;     // 8-byte total length placeholder
    put_be(msg + pos, 0, 8); pos += 8;

    // --- Section 1 (identification) --- length 21
    {
        size_t s1 = pos;
        put_be(msg + pos, 21, 4); pos += 4;  // length
        msg[pos++] = 1;                       // section number
        put_be(msg + pos, 0, 2); pos += 2;    // originating centre
        put_be(msg + pos, 0, 2); pos += 2;    // sub-centre
        msg[pos++] = 2;                       // master tables version
        msg[pos++] = 0;                       // local tables version
        msg[pos++] = 1;                       // significance of ref time
        put_be(msg + pos, 2024, 2); pos += 2; // year
        msg[pos++] = 1;                       // month
        msg[pos++] = 1;                       // day
        msg[pos++] = 0;                       // hour
        msg[pos++] = 0;                       // minute
        msg[pos++] = 0;                       // second
        msg[pos++] = 0;                       // production status
        msg[pos++] = 1;                       // type of processed data
        (void)s1;
    }

    // --- Section 3 (grid definition, template 3.0 lat/lon) ---
    // We encode a small grid (nx*ny) that gives ndpts points; but let the
    // fuzzer control ndpts separately via sections 5/7. Here we use a simple
    // 1x1-ish grid template whose Ndatapts field (octets 7-10) is ndpts.
    {
        // template 3.0 has 72-byte total section length typically
        size_t s3start = pos;
        put_be(msg + pos, 72, 4); pos += 4;      // length (placeholder-ish)
        msg[pos++] = 3;                           // section number
        msg[pos++] = 0;                           // source of grid definition
        put_be(msg + pos, ndpts, 4); pos += 4;    // number of data points
        msg[pos++] = 0;                           // num octets for optional list
        msg[pos++] = 0;                           // interpretation of list
        put_be(msg + pos, 0, 2); pos += 2;        // grid definition template number = 0
        // fill the rest of the 3.0 template with zeros up to length 72
        size_t want = s3start + 72;
        while( pos < want && pos < sizeof(msg) ) msg[pos++] = 0;
    }

    // --- Section 4 (product definition) --- FUZZED ---
    // The real length is what we actually write, but we advertise sec4Len,
    // and set a product definition template number the fuzzer controls.
    {
        size_t s4start = pos;
        // advertised length (fuzzed) -- may be inconsistent with real bytes
        put_be(msg + pos, sec4Len, 4); pos += 4;
        msg[pos++] = 4;                            // section number
        put_be(msg + pos, 0, 2); pos += 2;         // number of coordinate values
        put_be(msg + pos, pdsTmplNum, 2); pos += 2;// product definition template number (FUZZED)
        // Splice some fuzz bytes as the (short) template body so that the
        // template-entry count exceeds the bytes present -> gbits overrun.
        size_t copyN = tailLen;
        if( copyN > 32 ) copyN = 32;
        for( size_t i = 0; i < copyN && pos < sizeof(msg); ++i )
            msg[pos++] = tail[i];
        (void)s4start;
    }

    // --- Section 5 (data representation, template 5.0 simple packing) ---
    {
        put_be(msg + pos, 21, 4); pos += 4;        // length
        msg[pos++] = 5;                            // section number
        put_be(msg + pos, ndpts, 4); pos += 4;     // number of data points
        put_be(msg + pos, 0, 2); pos += 2;         // data representation template number = 0 (simple)
        // template 5.0 body:
        put_be(msg + pos, 0, 4); pos += 4;         // reference value (IEEE float) = 0
        put_be(msg + pos, 0, 2); pos += 2;         // binary scale factor
        put_be(msg + pos, 0, 2); pos += 2;         // decimal scale factor
        msg[pos++] = nbits;                        // bits per value (FUZZED)
        msg[pos++] = 0;                            // type of original field values
    }

    // --- Section 6 (bitmap) --- no bitmap ---
    {
        put_be(msg + pos, 6, 4); pos += 4;         // length
        msg[pos++] = 6;                            // section number
        msg[pos++] = 255;                          // bitmap indicator = 255 (no bitmap)
    }

    // --- Section 7 (data) --- deliberately short ---
    {
        size_t s7start = pos;
        // advertise some length but only write a couple of payload bytes,
        // so simunpack/g2_unpack4 can be driven to read past the buffer.
        put_be(msg + pos, 5, 4); pos += 4;         // length = 5 (header only + 0 data)
        msg[pos++] = 7;                            // section number
        // no data bytes -> inconsistent with ndpts*nbits
        (void)s7start;
    }

    // --- "7777" end marker ---
    if( pos + 4 <= sizeof(msg) )
    {
        memcpy(msg + pos, "7777", 4); pos += 4;
    }

    // Patch total length (section 0 octets 9-16)
    put_be(msg + totalLenPos, (uint64_t)pos, 8);

    // ---- Feed through the public API ------------------------------------
    const char *memfile = "/vsimem/grib_h4_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        memfile, reinterpret_cast<GByte *>(msg), (vsi_l_offset)pos, FALSE);
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpenEx(memfile, GDAL_OF_RASTER, nullptr, nullptr, nullptr);
    }
    catch( ... )
    {
        CPLPopErrorHandler();
        VSIUnlink(memfile);
        return 0;
    }

    if( hDS != nullptr )
    {
        try
        {
            int nBands = GDALGetRasterCount(hDS);
            for( int b = 1; b <= nBands; ++b )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if( hBand == nullptr ) continue;
                int xs = GDALGetRasterBandXSize(hBand);
                int ys = GDALGetRasterBandYSize(hBand);
                if( xs > 0 && ys > 0 && (int64_t)xs * ys <= 1 << 20 )
                {
                    std::vector<double>();
                    double val = 0;
                    (void)GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1,
                                       &val, 1, 1, GDT_Float64, 0, 0);
                }
            }
        }
        catch( ... )
        {
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(memfile);
    return 0;
}