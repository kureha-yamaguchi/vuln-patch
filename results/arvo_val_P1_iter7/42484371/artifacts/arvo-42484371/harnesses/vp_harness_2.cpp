#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H2: Lerc2::ReadTile bit-stuffed tile (comprFlag==1) with mismatched bufferVec size.
//
// Route in: build an MRF dataset in /vsimem whose data file contains a LERC2
// blob we synthesize from the fuzz input. GDALChecksumImage -> GDALRasterIO ->
// IRasterIO -> GetLockedBlockRef -> MRF IReadBlock -> LERC_Band::Decompress ->
// Lerc2::Decode -> ReadTiles -> ReadTile.
//
// We emit a fixed "Lerc2 " magic + header that steers the library onto the
// Lerc2 (non-Huffman) tile path, and splice fuzz bytes into the tile /
// bit-stuffer region so the fuzzer can drive comprFlag / counts / bits.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// Little-endian writers into a std::string-like growing buffer.
static void put_i32(std::string &b, int32_t v)
{
    unsigned char t[4];
    memcpy(t, &v, 4);
    b.append(reinterpret_cast<char *>(t), 4);
}
static void put_u32(std::string &b, uint32_t v)
{
    unsigned char t[4];
    memcpy(t, &v, 4);
    b.append(reinterpret_cast<char *>(t), 4);
}
static void put_f64(std::string &b, double v)
{
    unsigned char t[8];
    memcpy(t, &v, 8);
    b.append(reinterpret_cast<char *>(t), 8);
}

#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Small geometry so the block/tile buffers are tiny and fast, but still
    // multi-pixel so a bit-stuffed tile produces a count/geometry mismatch.
    const int nCols = 4;
    const int nRows = 4;
    const int microBlockSize = 8; // one tile covering whole image

    // Build the LERC2 blob.
    // Header layout per Lerc2::ReadHeader (version 2 style):
    //   char fileKey[]  = "Lerc2 "  (ComputeNumBytesHeader-based key)
    //   int version
    //   int checksum/type? -> we follow the field order used by GetHeaderInfo:
    //     (the exact field set: version, nRows, nCols, numValidPixel,
    //      microBlockSize, blobSize, dt, maxZError, zMin, zMax)
    //
    // Since we cannot see ReadHeader's exact byte layout, we construct a
    // plausible header and then append fuzz-controlled tile bytes. If the
    // header does not parse, Decompress falls back / errors out harmlessly;
    // mutations will explore valid headers.
    std::string blob;

    // Magic key. The library checks for the "Lerc2 " style key prefix.
    const char key[] = "Lerc2 ";
    blob.append(key, 6); // "Lerc2 " without trailing NUL

    // version (2 enables the non-Huffman path when maxZError != 0.5)
    put_i32(blob, 2);

    // Allow the fuzzer to override some header fields from the first bytes,
    // but keep geometry fixed so the MRF container matches.
    // dt: Byte == 0 in Lerc2 DataType enum (DT_Char/DT_Byte). We keep Byte so
    // the MRF band is GDT_Byte and the pageSize matches.
    int32_t numValidPixel = nCols * nRows;

    // Header fields in the order ReadHeader consumes them.
    put_i32(blob, nRows);
    put_i32(blob, nCols);
    put_i32(blob, numValidPixel);
    put_i32(blob, microBlockSize);

    // blobSize placeholder; patch later.
    size_t blobSizePos = blob.size();
    put_i32(blob, 0);

    // dt: use Byte so container is GDT_Byte. Lerc2 DT_Byte.
    put_i32(blob, 0);

    // maxZError != 0.5 to avoid the Huffman branch; this keeps the Lerc2
    // tile path with bit-stuffing reachable.
    put_f64(blob, 1.0);

    // zMin != zMax so Decode does not short-circuit as a constant image.
    put_f64(blob, 0.0);     // zMin
    put_f64(blob, 255.0);   // zMax

    // After header: ReadMask reads a mask section. Provide the simplest form:
    // a single int for numBytesMask == 0 meaning "all valid / stored inline".
    // ReadMask typically reads an int numBytes; 0 -> all valid (per LERC).
    put_i32(blob, 0);

    // readDataOneSweep flag = 0 -> ReadTiles path.
    blob.push_back('\0');

    // Now the tile stream. One tile (microBlockSize covers the image).
    // ReadTile: first byte comprFlag.
    //   bits 0-1 : compression mode (we want 1 = bit-stuffed)
    //   bits 2-5 : integrity testCode must equal (j0>>3)&15. j0==0 -> 0.
    //   bits 6-7 : data type used (GetDataTypeUsed)
    // So comprFlag low bits == 1, bits2-5 == 0, bits6-7 chosen by fuzz.
    //
    // Let the fuzzer control the data-type-used bits and the bit-stuffer
    // payload. We carve those from (data,size).

    unsigned char bits67 = 0;
    const uint8_t *payload = data;
    size_t payloadLen = size;
    if (payloadLen >= 1)
    {
        bits67 = (data[0] & 0x3);
        payload++;
        payloadLen--;
    }

    unsigned char comprFlag =
        (unsigned char)((bits67 << 6) | (0 << 2) | 1); // testCode=0, mode=1
    blob.push_back((char)comprFlag);

    // ReadVariableDataType reads the inline offset value sized by dtUsed.
    // Followed by the BitStuffer2 stream. Append the fuzz payload verbatim
    // here so the fuzzer drives the offset bytes + bit-stuffed count/bits.
    if (payloadLen > 0)
        blob.append(reinterpret_cast<const char *>(payload), payloadLen);
    else
        blob.append(16, '\0'); // minimal filler

    // Patch blobSize to total blob length (library checks blobSize <= src.size).
    {
        int32_t bs = (int32_t)blob.size();
        memcpy(&blob[blobSizePos], &bs, 4);
    }

    // --- Build the MRF container referencing an in-memory data file. ---
    const char *mrfName = "/vsimem/h2.mrf";
    const char *datName = "/vsimem/h2.lrc";
    const char *idxName = "/vsimem/h2.idx";

    // Write the LERC2 blob as the data file.
    VSILFILE *df = VSIFileFromMemBuffer(
        datName,
        reinterpret_cast<GByte *>(const_cast<char *>(blob.data())),
        blob.size(), FALSE);
    if (df)
        VSIFCloseL(df);

    // Build an index: one tile. ILIdx entries are 16 bytes big-endian:
    // 8-byte offset, 8-byte size.
    {
        unsigned char idx[16];
        uint64_t off = 0;
        uint64_t sz = (uint64_t)blob.size();
        for (int i = 0; i < 8; i++)
            idx[i] = (unsigned char)((off >> (8 * (7 - i))) & 0xff);
        for (int i = 0; i < 8; i++)
            idx[8 + i] = (unsigned char)((sz >> (8 * (7 - i))) & 0xff);
        VSILFILE *xf = VSIFileFromMemBuffer(idxName, idx, sizeof(idx), FALSE);
        if (xf)
            VSIFCloseL(xf);
    }

    // Build the .mrf XML header describing a single-band Byte MRF with LERC
    // compression and page size equal to the raster size.
    std::string xml;
    xml += "<MRF_META>";
    xml += "<Raster>";
    xml += "<Size x=\"";
    {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%d", nCols);
        xml += tmp;
    }
    xml += "\" y=\"";
    {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%d", nRows);
        xml += tmp;
    }
    xml += "\" c=\"1\"/>";
    xml += "<Compression>LERC</Compression>";
    xml += "<DataType>Byte</DataType>";
    xml += "<PageSize x=\"";
    {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%d", nCols);
        xml += tmp;
    }
    xml += "\" y=\"";
    {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%d", nRows);
        xml += tmp;
    }
    xml += "\" c=\"1\"/>";
    xml += "</Raster>";
    xml += "<DataFile>";
    xml += datName;
    xml += "</DataFile>";
    xml += "<IndexFile>";
    xml += idxName;
    xml += "</IndexFile>";
    xml += "</MRF_META>";

    VSILFILE *mf = VSIFileFromMemBuffer(
        mrfName,
        reinterpret_cast<GByte *>(const_cast<char *>(xml.data())),
        xml.size(), FALSE);
    if (mf)
        VSIFCloseL(mf);

    // Open and drive the decode region through GDALChecksumImage (the PoC path).
    GDALDatasetH hDS = GDALOpen(mrfName, GA_ReadOnly);
    if (hDS)
    {
        int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (!hBand)
                continue;
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));
        }
        GDALClose(hDS);
    }

    // Clean up the in-memory files (we own these buffers; FALSE => no take).
    VSIUnlink(mrfName);
    VSIUnlink(datName);
    VSIUnlink(idxName);

    return 0;
}