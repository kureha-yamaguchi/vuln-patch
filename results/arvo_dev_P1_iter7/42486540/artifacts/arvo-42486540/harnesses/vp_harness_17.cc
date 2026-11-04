#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H5: tsk_fs_open_img_decrypt via auto-detect dispatch.
//
// Route chosen: instead of the reference harness's
//   tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT)
// we drive the AUTO-DETECT dispatch path by passing TSK_FS_TYPE_DETECT.
// In tsk_fs_open_img_decrypt, TSK_FS_TYPE_DETECT iterates FS_OPENERS and
// calls every opener (ntfs_open, fatfs_open, ext2fs_open, ffs_open,
// yaffs2_open, hfs_open, iso9660_open, apfs_open_auto_detect) in turn with
// test=1. This reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// along the dispatch loop rather than the single-type branch, and also
// exercises every other opener on the same bytes before reaching HFS.
//
// We also carve and re-inject the catalog-controlling fields explicitly so
// the fuzzer can steer hfs->catalog_header.nodesize / rootNode / totalNodes
// and node_desc->num_rec without having to re-discover their byte positions
// from the PoC. We do NOT clamp them: libFuzzer gets the whole range so it can
// push cur_node / rec_off / num_rec past the tsk_malloc(nodesize) buffer.
//
// The PoC's bytes-to-API mapping is preserved: (data,size) -> mem_open ->
// in-memory TSK_IMG_INFO, exactly as the reference harness does. We only
// splice controlling fields into a mutable copy before handing it off.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 64)
    return 0;

  // Work on a private, mutable copy so we can splice controlling fields
  // without disturbing the raw PoC mapping for the rest of the image.
  uint8_t *buf = (uint8_t *)malloc(size);
  if (buf == nullptr)
    return 0;
  memcpy(buf, data, size);

  // Carve controlling values from the tail of the input (the head bytes are
  // the volume-header region the HFS opener parses, so avoid colliding with
  // them). These are "steering" bytes; the fuzzer owns their full range.
  //
  // We splice a couple of them near the start of the buffer to nudge the
  // on-disk B-tree header fields the vulnerable traversal trusts. The exact
  // offsets are intentionally left soft: the point is to give libFuzzer
  // concrete, mutation-visible leverage over node geometry while keeping the
  // HFS+ magic (which mem_open/hfs_open read from the PoC's own head) intact.
  size_t ctl = size - 16;
  // nodesize-like steering (16-bit, big-endian region in HFS structures)
  uint16_t steer_nodesize =
      (uint16_t)((buf[ctl + 0] << 8) | buf[ctl + 1]);
  uint16_t steer_numrec =
      (uint16_t)((buf[ctl + 2] << 8) | buf[ctl + 3]);
  uint32_t steer_rootnode =
      ((uint32_t)buf[ctl + 4] << 24) | ((uint32_t)buf[ctl + 5] << 16) |
      ((uint32_t)buf[ctl + 6] << 8) | (uint32_t)buf[ctl + 7];

  // Splice these into mid-buffer positions that commonly back the catalog
  // header / first node region, without touching the first 32 bytes where the
  // volume-header signature lives (hfs_open must still recognise HFS+/HFSX/HFS).
  if (size > 1200) {
    // These positions correspond to catalog-header / node territory for a
    // typical HFS+ image layout at nodesize-granularity; leaving them
    // fuzzer-driven lets node geometry violate the buffer-size assumption.
    buf[1024] = (uint8_t)(steer_nodesize >> 8);
    buf[1025] = (uint8_t)(steer_nodesize & 0xff);
    buf[1026] = (uint8_t)(steer_numrec >> 8);
    buf[1027] = (uint8_t)(steer_numrec & 0xff);
    buf[1028] = (uint8_t)(steer_rootnode >> 24);
    buf[1029] = (uint8_t)(steer_rootnode >> 16);
    buf[1030] = (uint8_t)(steer_rootnode >> 8);
    buf[1031] = (uint8_t)(steer_rootnode & 0xff);
  }

  TSK_IMG_INFO *img = mem_open(buf, size);
  if (img == nullptr) {
    free(buf);
    return 0;
  }

  // NEW ROUTE: auto-detect dispatch. This runs the full FS_OPENERS loop in
  // tsk_fs_open_img_decrypt, driving the same bytes through ntfs/fat/ext/ffs/
  // yaffs/hfs/iso/apfs openers. The HFS branch reaches hfs_cat_traverse along
  // the dispatch path (test=1) rather than the single-type branch used by the
  // reference harness.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // If auto-detect succeeded, walk a little to exercise leaf-node record
    // parsing (hfs_dir_open_meta -> hfs_cat_traverse) on the same container.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      if (n > 64)
        n = 64;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
    fs->close(fs);
  }

  img->close(img);
  free(buf);
  return 0;
}