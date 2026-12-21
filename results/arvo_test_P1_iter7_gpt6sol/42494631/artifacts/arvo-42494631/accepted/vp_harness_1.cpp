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
  std::string name;
  const char *type;
  unsigned width;
};

struct Type {
  const char *name;
  unsigned width;
};

static const Type kTypes[] = {
    {"uchar", 1}, {"char", 1}, {"ushort", 2}, {"uint", 4},
    {"uchar", 1}, {"float", 4}, {"int", 4}, {"double", 8}};

static const char *const kNames[] = {
    "alpha", "diffuse_alpha", "red", "green",
    "blue", "x", "y", "z",
    "r", "g", "b", "diffuse_red",
    "diffuse_green", "diffuse_blue", "rgb", "opacity"};

std::string propertyName(const uint8_t *data, size_t size,
                         unsigned selector, unsigned index) {
  if (!(selector & 0x80))
    return kNames[selector % 16];

  // Permit names outside the color-property vocabulary while keeping each
  // generated header token syntactically valid.
  std::string name;
  const unsigned length = 1 + (selector & 15);
  for (unsigned j = 0; j < length; ++j) {
    const unsigned char c = data[(8 + 16 * index + j) % size];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_')
      name.push_back(static_cast<char>(c));
    else
      name.push_back('_');
  }
  return name;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8 || size > 65536)
    return 0;

  // Run the assigned binary-big-endian route first. In particular, the seed
  // selects an unsigned-char alpha property before any red property.
  std::vector<Property> properties;
  const Type &first_type = kTypes[data[1] & 7];
  const Property dependent = {
      propertyName(data, size, data[0], 0),
      first_type.name, first_type.width};

  if ((data[3] & 2) == 0)
    properties.push_back({"red", "uchar", 1});
  properties.push_back(dependent);

  for (unsigned i = 0; i < (data[3] & 7); ++i) {
    const unsigned name_selector = data[(4 + 2 * i) % size];
    const Type &type = kTypes[data[(5 + 2 * i) % size] & 7];
    properties.push_back({
        propertyName(data, size, name_selector, i + 1),
        type.name, type.width});
  }

  const unsigned vertex_count = data[2];  // Full uint8_t range, including zero.
  std::string header = "ply\nformat binary_big_endian 1.0\n";
  header += "element vertex " + std::to_string(vertex_count) + "\n";
  unsigned vertex_width = 0;
  for (const Property &property : properties) {
    header += "property ";
    header += property.type;
    header += " ";
    header += property.name;
    header += "\n";
    vertex_width += property.width;
  }
  header += "end_header\n";

  std::string body;
  body.reserve(static_cast<size_t>(vertex_count) * vertex_width);
  size_t cursor = 8;
  for (unsigned vertex = 0; vertex < vertex_count; ++vertex)
    for (const Property &property : properties)
      for (unsigned byte = 0; byte < property.width; ++byte)
        body.push_back(static_cast<char>(data[(cursor++) % size]));

  char be_filename[256];
  sprintf(be_filename, "/tmp/libfuzzer.%d.be", getpid());
  FILE *fp = fopen(be_filename, "wb");
  if (fp) {
    fwrite(header.data(), 1, header.size(), fp);
    fwrite(body.data(), 1, body.size(), fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(be_filename, cloud_blob);
    unlink(be_filename);
  }

  // Preserve the reference harness's byte-for-byte API mapping so the
  // recorded PoC remains an anchor alongside the constructed variant.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());
  fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  pcl::PCLPointCloud2 cloud_blob;
  pcl::PLYReader reader;
  reader.read(filename, cloud_blob);
  unlink(filename);
  return 0;
}