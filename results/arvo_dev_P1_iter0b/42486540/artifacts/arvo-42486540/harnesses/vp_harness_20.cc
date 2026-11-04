// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow family.
//
// Root cause: hfs_cat_traverse() allocates a node buffer of `nodesize`
// (from catalog_header.nodesize) and then indexes into it using record
// offsets and counts taken from the on-disk B-tree node WITHOUT validating
// that those offsets stay inside the allocated `nodesize` bytes. The known
// PoC drives this through hfs_open() -> hfs_find_highest_inum() ->
// hfs_cat_traverse() (an HFS_BT_NODE_TYPE_IDX walk).
//
// This harness anchors on the SAME byte->API mapping as the reference
// fls fuzzer (raw bytes -> mem_open() image, no re-encoding, so the recorded
// PoC remains a valid seed), but diverges on the CALL SEQUENCE: instead of
// only letting hfs_open() internally invoke the catalog traversal, it then
// drives the SAME opened filesystem through the directory-walk entry point
// hfs_dir_open_meta() (reached via tsk_fs_dir_open_meta) and through
// tsk_fs_path2inum(). Both of those paths re-enter hfs_cat_traverse() and
// hfs_cat_get_record_offset() along a *different* call stack than
// hfs_find_highest_inum(), so a fault there has a distinct innermost
// context, exercising the under-fuzzed sibling routes into the touched code.
//
// It also adds a tagged metamorphic/consistency oracle on the catalog
// header geometry that no sanitizer performs: any correct HFS catalog that
// hfs_open accepted must have a nodesize large enough to hold a B-tree node
// descriptor and a rootNode within totalNodes. If hfs_open succeeded yet the
// geometry is self-contradictory (the precondition hfs_cat_traverse relies
// on but never fully enforces), we report it.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Same bytes-to-API mapping as the reference harness: raw image bytes.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open as HFS specifically (not DETECT) so we always drive the HFS opener,
  // which is the frame family under analysis. hfs_open() internally calls
  // hfs_find_highest_inum() -> hfs_cat_traverse() (the original anchor path).
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // ---- Oracle: validate catalog geometry invariants that hfs_cat_traverse
    // assumes but does not fully enforce. We re-derive the header fields from
    // the public TSK_FS_INFO the same way the file system layer does. We can
    // only reach the HFS_INFO through the fs pointer; HFS_INFO embeds the
    // TSK_FS_INFO as its first member, so the fs pointer IS the HFS_INFO.
    HFS_INFO *hfs = (HFS_INFO *) fs;

    uint16_t nodesize =
        tsk_getu16(fs->endian, hfs->catalog_header.nodesize);
    uint32_t rootNode =
        tsk_getu32(fs->endian, hfs->catalog_header.rootNode);
    uint32_t totalNodes =
        tsk_getu32(fs->endian, hfs->catalog_header.totalNodes);

    // A node buffer is malloc(nodesize). hfs_cat_traverse then dereferences
    // node_desc (a hfs_btree_node) and reads 2-byte record offsets from the
    // tail of the buffer. If nodesize is smaller than a node descriptor yet
    // hfs_open still returned a usable fs, the traversal operates on a buffer
    // too small for its own fixed reads -- the exact precondition the known
    // overflow violates. hfs_cat_traverse has an internal guard for this, but
    // if a fix only hardened one caller, reaching here with a bad geometry
    // across a *surviving* open is evidence worth flagging.
    if (nodesize != 0 && nodesize < (uint16_t) sizeof(hfs_btree_node)) {
      fprintf(stderr,
              "[oracle:hfs_nodesize_too_small] opened HFS with nodesize=%u "
              "< sizeof(hfs_btree_node)=%zu rootNode=%u totalNodes=%u\n",
              (unsigned) nodesize, sizeof(hfs_btree_node),
              (unsigned) rootNode, (unsigned) totalNodes);
      std::abort();
    }

    // The traversal starts at rootNode and bounds-checks cur_node against
    // totalNodes. If rootNode itself is already past totalNodes but nonzero,
    // a correct open should not have produced a catalog that immediately
    // fails its own first sanity check; flag the contradiction.
    if (rootNode != 0 && totalNodes != 0 && rootNode > totalNodes) {
      fprintf(stderr,
              "[oracle:hfs_rootnode_oob] opened HFS with rootNode=%u > "
              "totalNodes=%u (nodesize=%u)\n",
              (unsigned) rootNode, (unsigned) totalNodes,
              (unsigned) nodesize);
      std::abort();
    }

    // ---- Divergent call sequence: re-enter the catalog B-tree traversal
    // through directory- and path-resolution entry points, which reach
    // hfs_cat_traverse()/hfs_cat_get_record_offset() along stacks that differ
    // from hfs_find_highest_inum(). This is the sibling route the existing
    // set has not walked.

    // 1) Open the root directory metadata -> hfs_dir_open_meta ->
    //    hfs_cat_get_record_offset -> hfs_cat_traverse.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Walk a bounded number of entries; each tsk_fs_dir_get may open file
      // metadata, which can re-enter the catalog B-tree lookups.
      size_t limit = n < 64 ? n : 64;
      for (size_t i = 0; i < limit; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // 2) Resolve a path -> tsk_fs_path2inum -> directory traversal ->
    //    hfs_dir_open_meta -> hfs_cat_traverse. Derive a path from the fuzz
    //    bytes so mutation can steer the lookup key.
    {
      size_t plen = size < 64 ? size : 64;
      char *path = (char *) malloc(plen + 2);
      if (path != nullptr) {
        path[0] = '/';
        for (size_t i = 0; i < plen; ++i) {
          unsigned char c = data[i];
          // Keep path components printable-ish and avoid embedded NULs.
          path[1 + i] = (c == 0) ? '_' : (char) c;
        }
        path[1 + plen] = '\0';

        TSK_INUM_T result = 0;
        tsk_fs_path2inum(fs, path, &result, nullptr);
        free(path);
      }
    }

    // 3) Open an arbitrary metadata inode taken from the fuzz input so the
    //    file-open path (tsk_fs_file_open_meta) drives catalog key lookups
    //    for a non-root CNID.
    {
      TSK_INUM_T addr = fs->root_inum;
      if (size >= 8) {
        addr = (TSK_INUM_T) data[4]
             | ((TSK_INUM_T) data[5] << 8)
             | ((TSK_INUM_T) data[6] << 16)
             | ((TSK_INUM_T) data[7] << 24);
      }
      if (addr >= fs->first_inum && addr <= fs->last_inum) {
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
        if (mf != nullptr)
          tsk_fs_file_close(mf);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}