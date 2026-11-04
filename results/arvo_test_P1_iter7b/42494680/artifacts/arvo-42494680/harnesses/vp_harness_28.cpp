#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// Map a PCLPointCloud2 field datatype to its byte size, using the public
// enum constants declared in pcl/PCLPointField.h (pulled in via PCLPointCloud2.h).
static unsigned long fieldTypeSize(int dt) {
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

  // Keep the reference harness byte-to-API mapping: the raw (data,size) bytes
  // become the PLY file contents, no prefix consumed, no re-encoding.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_h9.%d", (int)getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, 1, size, fp);
  fclose(fp);

  std::string path(filename);

  // ---- NEW ROUTE: drive the input through PLYReader::readHeader first. ----
  // No accepted harness calls readHeader; this parses the header and builds
  // cloud.fields / point_step / width / height before any read().
  {
    pcl::PLYReader header_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f h_origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf h_orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    int res = header_reader.readHeader(path, header_cloud, h_origin,
                                       h_orientation, ply_version,
                                       data_type, data_idx);

    if (res >= 0) {
      // ---- ORACLE: a correct PLY header must keep point_step consistent
      // with the declared field layout. point_step must be at least as large
      // as (max field offset + that field's type size) for every field.
      // If the header reports a point_step smaller than the data its own
      // fields address, downstream read() will index/memcpy past the buffer.
      unsigned long needed = 0;
      bool have_unknown = false;
      for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
        unsigned long ts = fieldTypeSize(header_cloud.fields[i].datatype);
        if (ts == 0) { have_unknown = true; continue; }
        unsigned long count = header_cloud.fields[i].count;
        if (count == 0) count = 1;
        unsigned long end = (unsigned long)header_cloud.fields[i].offset
                            + ts * count;
        if (end > needed)
          needed = end;
      }

      if (!have_unknown && header_cloud.fields.size() > 0 &&
          header_cloud.point_step > 0 &&
          needed > (unsigned long)header_cloud.point_step) {
        fprintf(stderr,
                "[oracle:h9-pointstep] field layout needs %lu bytes but "
                "point_step is %u\n",
                needed, header_cloud.point_step);
        std::abort();
      }

      // ---- ORACLE: row_step must equal width*point_step for a sane header.
      if (header_cloud.point_step > 0 && header_cloud.width > 0) {
        unsigned long expected_row =
            (unsigned long)header_cloud.width *
            (unsigned long)header_cloud.point_step;
        if ((unsigned long)header_cloud.row_step != expected_row &&
            header_cloud.row_step != 0) {
          fprintf(stderr,
                  "[oracle:h9-rowstep] row_step %u != width*point_step %lu\n",
                  header_cloud.row_step, expected_row);
          std::abort();
        }
      }
    }
  }

  // ---- Now drive the same file through the full read(), which executes the
  // range_grid post-processing (the anchored crash site). On the fixed build
  // this runs cleanly and the oracle above continues to exercise the header
  // path for mutated inputs; on the vulnerable build it may crash here, but
  // the header route has already been walked first.
  {
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_blob;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;

    reader.read(path, cloud_blob, origin, orientation, ply_version, 0);

    // ---- ORACLE: after a successful read, the materialised data must be
    // large enough for the organized cloud the header claims (width*height
    // points of point_step bytes). A range_grid remap that leaves data of
    // the wrong size relative to width*height*point_step would make
    // fromPCLPointCloud2 read past the end.
    if (cloud_blob.point_step > 0 &&
        cloud_blob.width > 0 && cloud_blob.height > 0) {
      unsigned long expected =
          (unsigned long)cloud_blob.width *
          (unsigned long)cloud_blob.height *
          (unsigned long)cloud_blob.point_step;
      if (!cloud_blob.data.empty() && cloud_blob.data.size() < expected) {
        fprintf(stderr,
                "[oracle:h9-datasize] data.size()=%zu < width*height*"
                "point_step=%lu\n",
                cloud_blob.data.size(), expected);
        std::abort();
      }
    }
  }

  unlink(filename);
  return 0;
}