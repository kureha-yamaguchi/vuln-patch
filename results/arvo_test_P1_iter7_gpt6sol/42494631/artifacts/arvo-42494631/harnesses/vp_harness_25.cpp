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
#include <vector>
#include <unistd.h>

namespace {

struct Property {
  const char* name;
  const char* type;
  std::size_t width;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 24)
    return 0;

  // Keep a valid binary-big-endian container while allowing the input to
  // reorder the color properties, including placing alpha before red.
  const char* color_names[4] = {"alpha", "blue", "green", "red"};
  for (std::size_t i = 0; i < 4; ++i) {
    const std::size_t j = i + data[1 + i] % (4 - i);
    const char* tmp = color_names[i];
    color_names[i] = color_names[j];
    color_names[j] = tmp;
  }

  static const char* const names[] = {
      "x", "y", "z", "red", "green", "blue", "alpha", "diffuse_red",
      "diffuse_green", "diffuse_blue", "rgb", "rgba", "nx", "ny",
      "nz", "intensity"};
  static const char* const types[] = {
      "uchar", "char", "ushort", "short", "uint", "int", "float", "double"};
  static const std::size_t widths[] = {1, 1, 2, 2, 4, 4, 4, 8};

  std::vector<Property> properties = {
      {"x", "float", 4}, {"y", "float", 4}, {"z", "float", 4}};

  const std::size_t extra_count = data[9] % 5;
  const auto add_extras = [&]() {
    for (std::size_t i = 0; i < extra_count; ++i) {
      const std::size_t type = data[15 + i] % 8;
      properties.push_back({names[data[11 + i] % 16], types[type],
                            widths[type]});
    }
  };
  const auto add_colors = [&]() {
    for (const char* name : color_names)
      properties.push_back({name, "uchar", 1});
  };

  if (data[10] & 1) {
    add_colors();
    add_extras();
  } else {
    add_extras();
    add_colors();
  }

  std::string ply = "ply\nformat binary_big_endian 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(static_cast<unsigned int>(data[0]));
  ply += '\n';

  std::size_t vertex_width = 0;
  for (const Property& property : properties) {
    ply += "property ";
    ply += property.type;
    ply += ' ';
    ply += property.name;
    ply += '\n';
    vertex_width += property.width;
  }
  ply += "end_header\n";

  // Wire bytes are copied in big-endian order; their values come directly
  // from the input rather than from a reconstructed PLY seed.
  const std::size_t body_size =
      static_cast<std::size_t>(data[0]) * vertex_width;
  const std::size_t body_start = ply.size();
  ply.append(body_size, '\0');
  if (size > 24) {
    for (std::size_t i = 0; i < body_size; ++i)
      ply[body_start + i] = static_cast<char>(data[24 + i % (size - 24)]);
  }

  char filename[256];
  std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  FILE* fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(ply.data(), ply.size(), 1, fp);
  std::fclose(fp);

  // Exercise the binary-big-endian full-read route first.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  // Exercise the same generated header through the separate public
  // header-reading entry point before replaying the original input.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(filename, cloud_blob, origin, orientation,
                      file_version, data_type, data_idx, 0);
  }

  // Preserve the reference harness's exact bytes-to-file mapping for the
  // recorded PoC and its mutations.
  fp = std::fopen(filename, "wb");
  if (!fp) {
    unlink(filename);
    return 0;
  }
  std::fwrite(data, size, 1, fp);
  std::fclose(fp);

  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  unlink(filename);
  return 0;
}