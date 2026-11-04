#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// Map a PCLPointCloud2 field datatype enum to its byte size.
static unsigned long datatypeSize(unsigned char dt) {
  switch (dt) {
    case pcl::PCLPointField::INT8:
    case pcl::PCLPointField::UINT8:
      return 1;
    case pcl::PCLPointField::INT16:
    case pcl::PCLPointField::UINT16:
      return 2;
    case pcl::PCLPointField::INT32:
    case pcl::PCLPointField::UINT32:
    case pcl::PCLPointField::FLOAT32:
      return 4;
    case pcl::PCLPointField::FLOAT64:
      return 8;
    default:
      return 0;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's exact byte-to-API mapping: the whole input is
  // the PLY file, written verbatim to a file and handed to the reader.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_hdr.%d", static_cast<int>(getpid()));

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  // -----------------------------------------------------------------------
  // NEW ROUTE: drive the input through the public readHeader() entry point,
  // which no accepted harness calls. readHeader builds cloud.fields and
  // point_step purely from the parsed header, without running the content
  // callbacks that size/fill cloud_->data. This lets us inspect the header's
  // self-consistency BEFORE the post-parse range_grid remap runs.
  // -----------------------------------------------------------------------
  {
    pcl::PLYReader header_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f h_origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf h_orient = Eigen::Quaternionf::Identity();
    int h_version = 0;
    int h_datatype = 0;
    unsigned int h_offset = 0;

    int rc = header_reader.readHeader(filename, header_cloud, h_origin,
                                      h_orient, h_version, h_datatype,
                                      h_offset);

    if (rc >= 0) {
      // ORACLE: any correct header parse must keep point_step consistent with
      // the declared fields. point_step must be at least the end offset of
      // every field (offset + its type size). The range_grid remap and the
      // vertex callbacks all index via point_step; if point_step is smaller
      // than the field layout implies, every downstream memcpy/read is sized
      // wrong regardless of index bounds. This is the header-level invariant
      // the crash's remap trusts but never verifies.
      unsigned long ps = static_cast<unsigned long>(header_cloud.point_step);
      bool layout_ok = true;
      unsigned long max_end = 0;
      for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
        unsigned long tsz = datatypeSize(header_cloud.fields[i].datatype);
        unsigned long cnt = header_cloud.fields[i].count;
        if (cnt == 0) cnt = 1;
        unsigned long end =
            static_cast<unsigned long>(header_cloud.fields[i].offset) +
            tsz * cnt;
        if (end > max_end)
          max_end = end;
      }
      if (max_end > ps && ps != 0)
        layout_ok = false;

      if (!layout_ok) {
        fprintf(stderr,
                "[oracle:ply_header_pointstep] field layout end %lu exceeds "
                "point_step %lu\n",
                max_end, ps);
        std::abort();
      }

      // ORACLE: width*height*point_step must equal data.size() for a parsed,
      // organized cloud in a self-consistent header-only state. readHeader
      // itself leaves data empty (0), which is fine; we only check when the
      // dimensions were set but contradict a non-empty buffer. This catches a
      // header whose declared dimensions cannot match any legal data sizing.
      // (Guarded so legitimate empty-data headers do not trip it.)
      unsigned long expect =
          static_cast<unsigned long>(header_cloud.width) *
          static_cast<unsigned long>(header_cloud.height) * ps;
      unsigned long have = static_cast<unsigned long>(header_cloud.data.size());
      if (have != 0 && expect != have) {
        fprintf(stderr,
                "[oracle:ply_header_dims] width*height*point_step=%lu != "
                "data.size()=%lu\n",
                expect, have);
        std::abort();
      }
    }
  }

  // -----------------------------------------------------------------------
  // ANCHOR: now run the full read() on the same file. On the vulnerable build
  // the PoC reaches PLYReader::read's range_grid remap and crashes there,
  // exactly as the reference harness does. On a fixed build, the header route
  // above has already explored, and the fuzzer mutates from here.
  // -----------------------------------------------------------------------
  {
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_blob;
    reader.read(filename, cloud_blob);
  }

  unlink(filename);
  return 0;
}