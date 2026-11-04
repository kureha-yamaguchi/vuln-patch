#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// HFS signature magic values (see tsk/fs/tsk_hfs.h). Defined locally with
// unambiguous names to avoid depending on header macro availability.
static const uint16_t kSigHFS      = 0x4244; // 'BD'
static const uint16_t kSigHFSPLUS  = 0x482B; // 'H+'

// Big-endian stores: HFS/HFS+ on-disk structures are big-endian.
static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- ANCHOR: reproduce the reference harness's byte-to-API mapping. ---
    // The recorded PoC was shaped for this exact call; feed (data,size)
    // straight to the public API through an in-memory image.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Walk through directory-enumeration path as well so that on a
                // fixed build the full exploration still runs.
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // --- EXPLORE (H4): HFS-wrapped HFS+ recursion path. ---
    // Build an outer HFS MDB whose signature is HFS and whose drEmbedSigWord
    // is HFS+, forcing hfs_open to recurse at hfsplus_offset computed from
    // wrapper fields. The inner HFS+ volume (with a corrupt catalog node)
    // is placed at an attacker-chosen offset carved from the fuzz bytes.
    //
    // Layout of the synthetic container:
    //   bytes [0 .. HFS_VH_OFF)   : padding (the superblock lives at HFS_VH_OFF)
    //   outer MDB at HFS_VH_OFF    : wrapper header, we overwrite key fields
    //   inner HFS+ volume          : spliced in from the fuzz payload
    //
    // We overlay the fuzz data as the base image so the catalog bytes etc.
    // come straight from mutated input, then stamp the wrapper fields the
    // library must see to take the recursion branch.

    if (size < 32)
        return 0;

    // HFS_VH_OFF is the byte offset of the volume header within a volume
    // (1024 for HFS/HFS+). Use the project's constant if visible; otherwise
    // fall back to 1024 which is the on-disk standard.
#ifdef HFS_VH_OFF
    const size_t vh_off = (size_t)HFS_VH_OFF;
#else
    const size_t vh_off = 1024;
#endif

    // Carve the wrapper geometry from the first fuzz bytes. Give libFuzzer the
    // whole range; do NOT clamp to "safe" values.
    uint16_t drAlBlSt    = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t drAlBlkSiz  = (uint32_t)((data[2] << 24) | (data[3] << 16) |
                                      (data[4] << 8) | data[5]);
    uint16_t startBlock  = (uint16_t)((data[6] << 8) | data[7]);

    // Allocate a container large enough to hold the volume header plus the
    // fuzz payload (which supplies the inner volume / catalog bytes).
    size_t container_size = vh_off + size + 4096;
    uint8_t *buf = (uint8_t *)calloc(1, container_size);
    if (buf == nullptr)
        return 0;

    // Splice the whole fuzz payload in after the volume-header region so the
    // inner HFS+ volume / catalog node bytes come from mutated input.
    memcpy(buf + vh_off, data, size);

    // Stamp the outer HFS wrapper MDB at vh_off.
    //
    // Field offsets within hfs_mdb (big-endian):
    //   0x00 drSigWord              (uint16) -> HFS signature
    //   0x14 drAlBlkSiz             (uint32) -> allocation block size
    //   0x1C drAlBlSt              (uint16) -> first alloc block offset (512b)
    //   0x7C drEmbedSigWord         (uint16) -> embedded signature (HFS+)
    //   0x7E drEmbedExtent_startBlock (uint16)
    //
    // These offsets follow the historical HFS MDB layout used by TSK.
    uint8_t *mdb = buf + vh_off;

    put_be16(mdb + 0x00, kSigHFS);              // drSigWord = HFS
    put_be32(mdb + 0x14, drAlBlkSiz);           // drAlBlkSiz
    put_be16(mdb + 0x1C, drAlBlSt);             // drAlBlSt
    put_be16(mdb + 0x7C, kSigHFSPLUS);          // drEmbedSigWord = HFS+
    put_be16(mdb + 0x7E, startBlock);           // embedded extent start block

    // The recursion offset computed by hfs_open:
    //   hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
    // The inner HFS+ volume header is read at offset + hfsplus_offset + HFS_VH_OFF.
    // We let the fuzzer control those fields; the inner volume bytes come from
    // the spliced payload. The inner catalog node is whatever those bytes form.

    {
        TSK_IMG_INFO *img = mem_open(buf, container_size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    free(buf);
    return 0;
}