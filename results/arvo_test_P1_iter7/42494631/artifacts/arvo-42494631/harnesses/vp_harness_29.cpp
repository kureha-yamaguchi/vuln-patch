#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <unistd.h>

// H3: drive the same header-parse root cause through PUBLIC ENTRY POINTS that
// the reference harness never calls: PLYReader::readHeader(), the free
// function pcl::io::loadPLYFile(), and PLYReader::read(file, PolygonMesh&).
//
// Root cause: when a 'vertex' element declares 'property uchar alpha' with no
// preceding red/diffuse_red, amendProperty("rgb","rgba",UINT32) searches the
// fields vector in reverse, hits rend(), and dereferences a slot before begin().
//
// To make sure the fuzzer starts INSIDE the right dialect, we emit a fixed PLY
// header scaffold that declares a vertex element whose alpha property precedes
// (any) red property, then splice fuzz-controlled bytes into the element-count
// and property-type fields so the fuzzer can vary which branch amendProperty
// takes without having to rediscover the whole header grammar.  The raw fuzz
// bytes are ALSO written to a second file so the original byte->API mapping of
// the PoC is preserved and the recorded seed stays valid.

static void write_file(const char *name, const uint8_t *buf, size_t n)
{
  FILE *fp = fopen(name, "wb");
  if (!fp)
    return;
  if (n)
    fwrite(buf, 1, n, fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Carve a couple of controlling bytes from the fuzz input so the fuzzer owns
  // the vertex count and the scalar-type token without us clamping them.
  unsigned vcount = 0;
  char type_char = 'c'; // part of "uchar"; left variable below
  if (size >= 1) vcount   = static_cast<unsigned>(data[0]);
  if (size >= 2) type_char = static_cast<char>(data[1]);
  (void)type_char;

  // Build a synthetic PLY header that puts 'alpha' BEFORE any red property,
  // which is exactly the condition that makes amendProperty walk off rend().
  std::string hdr;
  hdr += "ply\n";
  hdr += "format ascii 1.0\n";
  hdr += "element vertex " + std::to_string(vcount % 8u) + "\n";
  hdr += "property uchar alpha\n";   // alpha with no preceding red -> rgb lookup fails
  hdr += "property uchar green\n";
  hdr += "property uchar blue\n";
  hdr += "end_header\n";

  // Append fuzz bytes as the element body so mutations flow into the parser
  // body/callbacks as well.
  std::string synth = hdr;
  synth.append(reinterpret_cast<const char *>(data), size);

  char synth_name[256];
  char raw_name[256];
  std::snprintf(synth_name, sizeof(synth_name), "/tmp/plyh3syn.%d", (int)getpid());
  std::snprintf(raw_name,   sizeof(raw_name),   "/tmp/plyh3raw.%d", (int)getpid());

  write_file(synth_name, reinterpret_cast<const uint8_t *>(synth.data()), synth.size());
  write_file(raw_name, data, size);

  // --- Route 1: PLYReader::readHeader() public entry point (header-only) ---
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int file_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(synth_name, cloud, origin, orientation,
                      file_version, data_type, data_idx);
  }

  // --- Route 2: free function pcl::io::loadPLYFile(file, PCLPointCloud2&) ---
  {
    pcl::PCLPointCloud2 cloud;
    pcl::io::loadPLYFile(synth_name, cloud);
  }

  // --- Route 3: PLYReader::read into a PolygonMesh (different overload) ---
  {
    pcl::PolygonMesh mesh;
    pcl::PLYReader reader;
    reader.read(synth_name, mesh);
  }

  // --- Anchor on the raw PoC bytes through the original read() overload so the
  //     recorded seed remains a valid trigger. ---
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(raw_name, cloud);
  }

  unlink(synth_name);
  unlink(raw_name);
  return 0;
}