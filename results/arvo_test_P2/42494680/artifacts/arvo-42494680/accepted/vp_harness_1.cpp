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
#include <string>
#include <unistd.h>

static bool cloudConsistent(const pcl::PCLPointCloud2 &c)
{
  const std::size_t n = static_cast<std::size_t>(c.width) * c.height;
  if (n == 0 || c.point_step == 0 || c.data.empty())
    return false;
  if (c.data.size() != n * c.point_step)
    return false;
  if (c.row_step != c.width * c.point_step)
    return false;
  for (const auto &f : c.fields)
  {
    if (f.offset >= c.point_step)
      return false;
  }
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
  char outname[256];
  snprintf(outname, sizeof(outname), "/tmp/libfuzzer.out.%d.ply", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  // 1) Direct route: same mapping as the reference harness (PCLPointCloud2).
  pcl::PCLPointCloud2 cloud_blob;
  int rc_cloud = -1;
  try {
    pcl::PLYReader reader;
    rc_cloud = reader.read(filename, cloud_blob);
  } catch (...) {
    rc_cloud = -1;
  }

  // 2) Same bytes through the PolygonMesh overload: enables the face/polygon
  //    list-property callbacks (polygons_ != nullptr) alongside the vertex
  //    scalar/list/color/alpha callbacks touched by the fix.
  pcl::PolygonMesh mesh;
  int rc_mesh = -1;
  try {
    pcl::PLYReader reader2;
    rc_mesh = reader2.read(filename, mesh);
  } catch (...) {
    rc_mesh = -1;
  }

  // 3) Re-entrant use of a single reader object: state left over from the
  //    first parse (offsets, rgb_offset_before_, counts) must not leak.
  try {
    pcl::PLYReader reader3;
    pcl::PCLPointCloud2 c1, c2;
    reader3.read(filename, c1);
    reader3.read(filename, c2);
  } catch (...) {
  }

  // 4) Round trip the parsed cloud through the PLY writer and reader again,
  //    only when the reader produced a self-consistent cloud.
  if (rc_cloud >= 0 && cloudConsistent(cloud_blob)) {
    try {
      if (pcl::io::savePLYFile(outname, cloud_blob) == 0) {
        pcl::PLYReader reader4;
        pcl::PCLPointCloud2 again;
        reader4.read(outname, again);
      }
      if (pcl::io::savePLYFile(outname, cloud_blob,
                               Eigen::Vector4f::Zero(),
                               Eigen::Quaternionf::Identity(),
                               true, true) == 0) {
        pcl::PLYReader reader5;
        pcl::PCLPointCloud2 again;
        reader5.read(outname, again);
      }
    } catch (...) {
    }
    unlink(outname);
  }

  (void)rc_mesh;
  unlink(filename);
  return 0;
}