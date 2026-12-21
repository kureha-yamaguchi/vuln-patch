#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ascii_io.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

namespace {

bool write_file(const char* filename, const uint8_t* bytes, size_t size) {
  FILE* fp = std::fopen(filename, "wb");
  if (!fp)
    return false;
  const bool written = std::fwrite(bytes, 1, size, fp) == size;
  const bool closed = std::fclose(fp) == 0;
  return written && closed;
}

bool write_file(const char* filename, const std::string& text) {
  return write_file(filename,
                    reinterpret_cast<const uint8_t*>(text.data()),
                    text.size());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 65536)
    return 0;

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d",
                static_cast<int>(getpid()));

  // Exercise the separate public ASCII reader with complete numeric rows
  // derived from this input before entering the PLY reader.
  std::string coordinates;
  for (size_t row = 0; row < 2; ++row) {
    for (size_t column = 0; column < 3; ++column) {
      if (column)
        coordinates += ' ';
      coordinates += std::to_string(data[row * 3 + column]);
    }
    coordinates += '\n';
  }

  if (!write_file(filename, coordinates))
    return 0;
  {
    pcl::ASCIIReader ascii_reader;
    pcl::PCLPointCloud2 ascii_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int file_version = 0;
    ascii_reader.read(filename, ascii_cloud, origin, orientation,
                      file_version, 0);
  }

  // Keep the PLY syntax valid while allowing the input to choose color-field
  // names and declaration order. A dependent color field can appear first.
  static const char* const names[] = {
      "green", "blue", "alpha", "red",
      "diffuse_green", "diffuse_blue", "diffuse_alpha", "diffuse_red",
      "r", "g", "b", "a", "x", "y", "z", "rgb"
  };

  const size_t property_count = 1 + (data[5] & 3);
  const size_t vertex_count = 1 + (data[4] & 1);
  std::string ply = "ply\nformat ascii 1.0\n";
  ply += "element vertex " + std::to_string(vertex_count) + "\n";
  for (size_t column = 0; column < property_count; ++column) {
    ply += "property uchar ";
    ply += names[data[column] & 15];
    ply += '\n';
  }
  ply += "end_header\n";

  for (size_t row = 0; row < vertex_count; ++row) {
    for (size_t column = 0; column < property_count; ++column) {
      if (column)
        ply += ' ';
      ply += std::to_string(data[(6 + row * property_count + column) % size]);
    }
    ply += '\n';
  }

  if (!write_file(filename, ply)) {
    unlink(filename);
    return 0;
  }
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(filename, cloud);
  }

  // Preserve the reference harness's unchanged bytes-to-file-to-read mapping
  // for the recorded PoC and its mutations.
  if (write_file(filename, data, size)) {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(filename, cloud);
  }

  unlink(filename);
  return 0;
}