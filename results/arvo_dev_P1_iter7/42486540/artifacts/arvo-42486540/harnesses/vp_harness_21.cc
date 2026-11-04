#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_pool_open_img — APFS pool container route.
//
// Root-cause sibling of the HFS catalog-node out-of-bounds read:
// tsk_pool_open_img() builds an APFSPoolCompat from untrusted container
// bytes (block count, object-map fields, superblock sizes/counts) without
// bounds-validating those on-disk structure sizes before indexing into
// buffers sized by them — the same "trust the on-disk record/size field"
// assumption that hfs_cat_traverse makes about nodesize/num_rec/rec_off.
//
// This harness opens a NEW ROUTE into the region: it drives the fuzz bytes
// through the public pool opener tsk_pool_open_img() (not exercised by any
// accepted harness), with an APFS-like NX superblock spliced in so the
// library starts inside the APFS dialect, and leaves the controlling
// block-count / object-map fields owned by the fuzzer.

// APFS NX magic "NXSB" little-endian, located at offset 0x20 of the
// container superblock (after the 32-byte obj_phys header).
static const unsigned char APFS_NX_MAGIC[4] = {'N', 'X', 'S', 'B'};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need some minimum material to carve controlling fields and still have
    // a payload for the image body.
    if (size < 64)
        return 0;

    // Standard APFS block size used by the pool opener detection path.
    // The NX superblock lives in block 0. Build a block-aligned image so the
    // container reads succeed and reach the size/count-trusting code.
    const size_t kBlockSize = 4096;

    // Carve controlling fields explicitly from the leading fuzz bytes and
    // give libFuzzer the whole range (no clamping to "safe" values): these
    // are exactly the on-disk size/count fields that the pool construction
    // trusts.
    uint64_t block_size_field = 0;
    uint64_t block_count_field = 0;
    uint64_t omap_oid_field = 0;
    uint64_t xp_desc_blocks = 0;
    memcpy(&block_size_field, data + 0, 8);
    memcpy(&block_count_field, data + 8, 8);
    memcpy(&omap_oid_field, data + 16, 8);
    memcpy(&xp_desc_blocks, data + 24, 8);

    // Compose the in-memory image: at least a few blocks so that any
    // index/object-map follow-up read lands inside the buffer boundary
    // (and an out-of-bounds trusted offset actually reaches past it).
    size_t img_len = kBlockSize * 8;
    if (size > img_len)
        img_len = size; // let large PoCs flow through unchanged

    unsigned char *img_buf = (unsigned char *)calloc(1, img_len);
    if (img_buf == nullptr)
        return 0;

    // Splice the raw fuzz bytes across the whole image first — this preserves
    // the "pass (data, size) to the API the same way" mapping for the body,
    // so a mutated HFS/APFS PoC still flows in, and lets the fuzzer reach
    // deeper container structures.
    memcpy(img_buf, data, size < img_len ? size : img_len);

    // --- Build a minimal APFS NX container superblock in block 0 ---
    // obj_phys header occupies the first 32 bytes; nx magic at 0x20.
    // We intentionally only fix the magic/version-selecting bytes and let the
    // fuzzer own block-count and object-map fields (carved above), so the
    // size/count-trusting construction path runs on attacker-controlled data.

    // obj_phys.o_cksum (0..7) / o_oid (8..15) / o_xid (16..23) — leave as
    // whatever was spliced in, construction tolerates these.
    // o_type at 0x18, o_subtype at 0x1c — leave to fuzzer.

    // nx_magic at 0x20
    memcpy(img_buf + 0x20, APFS_NX_MAGIC, 4);

    // nx_block_size at 0x24 (uint32) — set to the real block size so the
    // reader paginates correctly and reaches the count-trusting logic.
    {
        uint32_t bs = (uint32_t)kBlockSize;
        memcpy(img_buf + 0x24, &bs, 4);
    }

    // nx_block_count at 0x28 (uint64) — fuzzer-controlled (trusted count).
    memcpy(img_buf + 0x28, &block_count_field, 8);

    // nx_features / incompat flags region (0x30..) — leave fuzzer bytes.

    // nx_uuid (0x48..0x57) — leave fuzzer bytes.

    // nx_next_oid (0x58) / nx_next_xid (0x60) — leave fuzzer bytes.

    // nx_xp_desc_blocks at 0x68 (uint32) — checkpoint descriptor area size,
    // another trusted count. Fuzzer-controlled.
    {
        uint32_t v = (uint32_t)xp_desc_blocks;
        memcpy(img_buf + 0x68, &v, 4);
    }

    // nx_omap_oid at 0x80 (uint64) — object map block id; a trusted pointer
    // into the container. Fuzzer-controlled.
    memcpy(img_buf + 0x80, &omap_oid_field, 8);

    // Also stuff the carved block_size_field somewhere the fuzzer can mutate
    // into an inconsistent value against the real block size, exercising the
    // "size field vs allocated buffer" mismatch that mirrors the HFS root
    // cause. Place it at 0x88 (unused-by-magic region) — if construction
    // reads any secondary size from here, it is attacker-controlled.
    memcpy(img_buf + 0x88, &block_size_field, 8);

    // Open an in-memory image over our constructed container.
    TSK_IMG_INFO *img = mem_open(img_buf, img_len);
    if (img == nullptr) {
        free(img_buf);
        return 0;
    }

    // --- NEW ROUTE: public pool opener over the APFS container ---
    TSK_IMG_INFO *imgs[1] = { img };
    TSK_OFF_T offsets[1] = { 0 };

    const TSK_POOL_INFO *pool =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);

    if (pool != nullptr && pool->close != nullptr) {
        pool->close(pool);
    }

    // Also drive the explicit-type path to cover the TSK_POOL_TYPE_APFS
    // branch of the same opener (different error handling, same construction).
    const TSK_POOL_INFO *pool2 =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_APFS);
    if (pool2 != nullptr && pool2->close != nullptr) {
        pool2->close(pool2);
    }

    img->close(img);
    free(img_buf);
    return 0;
}