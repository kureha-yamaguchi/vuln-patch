#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdlib>
#include <cstring>
#include <cstdio>

// HFS+ volume header lives at byte offset 1024 (HFS_VH_OFF).
// We craft a minimal HFS+ signature so hfs_open takes the HFS+ branch and
// proceeds into hfs_find_highest_inum -> hfs_cat_traverse. The attacker-
// controlled catalog node fields (nodesize/rootNode/totalNodes and the node
// record offsets) are spliced from the fuzz bytes without clamping, so THIS
// site sees values that may violate the "node indices stay in buffer" assumption.

static const int HFSPLUS_VH_OFF = 1024;
static const uint16_t SIG_HFSPLUS = 0x482B; // 'H+'

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough room for a header region plus some catalog payload.
  if (size < 64)
    return 0;

  // Build an in-memory image: base = fuzz bytes, then force the HFS+ magic
  // at the volume-header offset so the library starts inside the HFS+ dialect
  // instead of having to discover it.
  size_t img_size = size;
  if (img_size < (size_t)HFSPLUS_VH_OFF + 8)
    img_size = (size_t)HFSPLUS_VH_OFF + 8;

  uint8_t *buf = (uint8_t *)malloc(img_size);
  if (buf == nullptr)
    return 0;

  // Zero the tail region we may have grown into, then copy fuzz bytes.
  memset(buf, 0, img_size);
  memcpy(buf, data, size);

  // Stamp the HFS+ signature (big-endian on disk) so hfs_open accepts magic.
  // We only do this to steer into the branch; the rest of the header (and the
  // catalog B-tree header fields: nodesize, rootNode, totalNodes) remain
  // whatever the fuzzer placed, giving libFuzzer the whole range.
  buf[HFSPLUS_VH_OFF + 0] = (uint8_t)(SIG_HFSPLUS >> 8);
  buf[HFSPLUS_VH_OFF + 1] = (uint8_t)(SIG_HFSPLUS & 0xff);

  // ---- Route A: NEW path, explicit HFS type ----
  // tsk_fs_open_img with an explicit (non-DETECT) HFS type reaches
  // hfs_open through the TSK_FS_TYPE_ISHFS branch of tsk_fs_open_img_decrypt,
  // rather than the auto-detect opener loop. This is a distinct call path
  // into hfs_find_highest_inum -> hfs_cat_traverse than the recorded PoC,
  // which went through TSK_FS_TYPE_DETECT. Drive the bytes through it first.
  int explicit_opened = 0;
  {
    TSK_IMG_INFO *img = mem_open(buf, img_size);
    if (img != nullptr) {
      TSK_FS_INFO *fs =
          tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS);
      if (fs != nullptr) {
        explicit_opened = 1;
        // Exercise a little deeper on the successfully-opened FS so the fixed
        // build does real work along this route.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
          size_t n = tsk_fs_dir_getsize(dir);
          for (size_t i = 0; i < n && i < 8; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(dir);
        }
        fs->close(fs);
      }
      img->close(img);
    }
  }

  // ---- Route B: anchor path, auto-detect (same mapping as reference harness) ----
  // This re-exercises the recorded-PoC route (TSK_FS_TYPE_DETECT), which
  // feeds the exact same catalog traversal. We keep it so the seed PoC still
  // anchors, but place it AFTER the new route so that on a FIXED build the
  // whole harness runs and the fuzzer explores from Route A.
  int detect_opened = 0;
  {
    TSK_IMG_INFO *img = mem_open(buf, img_size);
    if (img != nullptr) {
      TSK_FS_INFO *fs =
          tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
      if (fs != nullptr) {
        detect_opened = 1;
        fs->close(fs);
      }
      img->close(img);
    }
  }

  // ---- Metamorphic oracle ----
  // Any correct implementation must agree on whether this image is a valid
  // HFS(+) volume regardless of whether we asked by explicit type or by
  // auto-detect: if the explicit-HFS open succeeded, auto-detect must also
  // have been able to recognize it as HFS (it may still report ambiguity by
  // returning NULL when *another* FS also matched, but it must not silently
  // treat a well-formed HFS volume as un-openable while the explicit path
  // accepts it when no competing FS matched). We only assert the direction
  // that holds unconditionally: a volume that auto-detect accepted as the
  // sole match must also open under the explicit HFS type, because the
  // explicit branch shares the identical magic/branch logic in hfs_open.
  //
  // Guard against the known-ambiguity case: if detect succeeded, explicit
  // must succeed too (same hfs_open code, same bytes, same offset).
  if (detect_opened && !explicit_opened) {
    fprintf(stderr,
            "[oracle:hfs_detect_vs_explicit] auto-detect accepted HFS volume "
            "but explicit TSK_FS_TYPE_HFS open rejected identical bytes\n");
    // This divergence means one path validated/traversed the catalog and the
    // other did not — a candidate for a fix that hardened only one route.
    std::abort();
  }

  free(buf);
  return 0;
}