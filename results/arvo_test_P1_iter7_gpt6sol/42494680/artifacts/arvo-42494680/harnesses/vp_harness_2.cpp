#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

namespace {

void appendBigEndian32(std::string& out, uint32_t value) {
  out.push_back(static_cast<char>(value >> 24));
  out.push_back(static_cast<char>(value >> 16));
  out.push_back(static_cast<char>(value >> 8));
  out.push_back(static_cast<char>(value));
}

std::string makeBigEndianPLY(const uint8_t* data, size_t size) {
  const unsigned vertices = data[0];
  const unsigned grid_cells = data[1];
  const bool intensity = (data[7] & 1) != 0;
  const bool alpha = (data[7] & 2) != 0;

  std::string ply =
      "ply\n"
      "format binary_big_endian 1.0\n"
      "obj_info num_cols " + std::to_string(grid_cells) + "\n"
      "obj_info num_rows 1\n"
      "element vertex " + std::to_string(vertices) + "\n"
      "property float x\n"
      "property float y\n"
      "property float z\n";

  if (intensity)
    ply += "property float intensity\n";
  if (alpha)
    ply += "property uchar alpha\n";

  ply += "element range_grid " + std::to_string(grid_cells) +
         "\nproperty list uchar int vertex_indices\nend_header\n";

  for (unsigned v = 0; v < vertices; ++v) {
    for (unsigned field = 0; field < 3 + static_cast<unsigned>(intensity);
         ++field) {
      const uint8_t sample = data[(8 + 4 * v + field) % size];
      appendBigEndian32(ply, 0x3f800000u | (uint32_t(sample) << 8));
    }
    if (alpha)
      ply.push_back(static_cast<char>(data[(8 + 4 * v + 3) % size]));
  }

  for (unsigned cell = 0; cell < grid_cells; ++cell) {
    ply.push_back('\1');

    uint32_t index;
    if (cell == 0) {
      // The seed's first index is near its declared vertex count. Other
      // entries retain unrestricted, four-byte indices from the fuzz input.
      index = data[2];
    } else {
      index = 0;
      for (unsigned byte = 0; byte < 4; ++byte)
        index = (index << 8) |
                data[(8 + 4 * (cell - 1) + byte) % size];
    }
    appendBigEndian32(ply, index);
  }

  return ply;
}

bool writeFile(const char* filename, const void* bytes, size_t size) {
  FILE* fp = fopen(filename, "wb");
  if (!fp)
    return false;
  const bool written = fwrite(bytes, size, 1, fp) == 1;
  fclose(fp);
  return written;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8)
    return 0;

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  const std::string big_endian = makeBigEndianPLY(data, size);
  if (!writeFile(filename, big_endian.data(), big_endian.size()))
    return 0;

  // Exercise the public loading entry point on the constructed dialect
  // before the direct reader call or the verbatim PoC call.
  pcl::PCLPointCloud2 loaded_cloud;
  pcl::io::loadPLYFile(filename, loaded_cloud);

  pcl::PCLPointCloud2 big_endian_cloud;
  pcl::PLYReader reader;
  Eigen::Vector4f origin;
  Eigen::Quaternionf orientation;
  int version = 0;
  reader.read(filename, big_endian_cloud, origin, orientation, version, 0);

  // Preserve the reference harness's bytes-to-file mapping for the seed.
  if (writeFile(filename, data, size)) {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader anchor_reader;
    anchor_reader.read(filename, cloud_blob);
  }

  unlink(filename);
  return 0;
}