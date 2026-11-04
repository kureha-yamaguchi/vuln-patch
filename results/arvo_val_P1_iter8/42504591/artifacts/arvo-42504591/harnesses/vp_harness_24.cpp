#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include <unistd.h>

// H6-adjacent route: drive the PoC bytes through the real public
// pcl::io::ply::ply_parser::parse() entry point (a function no accepted
// harness calls), registering lightweight, non-allocating scalar-property
// callbacks so the parser actually walks parse_scalar_property into the
// scalar callback path -- the same mechanism ply_to_ply_converter uses.
//
// Crucially, the callbacks here allocate NOTHING based on header-declared
// counts, so the harness itself can never OOM or overflow; only genuine
// library defects can surface.

namespace {

struct Consumer {
  // Element/property definition callbacks. These just record names; they
  // never size any buffer from the untrusted declared count, so no OOM.
  std::tuple<std::function<void()>, std::function<void()>>
  element_definition_callback(const std::string& /*element_name*/,
                              std::size_t /*count*/) {
    return std::make_tuple(
        std::function<void()>([] {}),
        std::function<void()>([] {}));
  }

  template <typename ScalarType>
  std::function<void(ScalarType)>
  scalar_property_definition_callback(const std::string& /*element_name*/,
                                      const std::string& /*property_name*/) {
    // Return a callback that merely consumes the value. No memory is touched
    // proportional to any declared count, so a bogus header cannot make the
    // harness overflow -- only the library can.
    return [](ScalarType value) {
      static volatile double sink = 0.0;
      sink += static_cast<double>(value);
    };
  }

  template <typename SizeType, typename ScalarType>
  std::tuple<std::function<void(SizeType)>,
             std::function<void(ScalarType)>,
             std::function<void()>>
  list_property_definition_callback(const std::string& /*element_name*/,
                                    const std::string& /*property_name*/) {
    return std::make_tuple(
        std::function<void(SizeType)>([](SizeType) {}),
        std::function<void(ScalarType)>([](ScalarType value) {
          static volatile double sink = 0.0;
          sink += static_cast<double>(value);
        }),
        std::function<void()>([] {}));
  }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Write the (data, size) bytes to a temp file exactly as the reference
  // harness does -- same byte-to-API mapping, so the recorded PoC remains a
  // valid trigger for the deeper parse path.
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_plyparse.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  if (size)
    fwrite(data, 1, size, fp);
  fclose(fp);

  // Route A (new): drive the PoC bytes through the low-level public
  // pcl::io::ply::ply_parser::parse() entry point with scalar-property
  // callbacks registered via the parser's own setter API.
  try {
    pcl::io::ply::ply_parser parser;
    Consumer consumer;

    // Silence parser diagnostics (no process-level side effects).
    parser.info_callback([](std::size_t, const std::string&) {});
    parser.warning_callback([](std::size_t, const std::string&) {});
    parser.error_callback([](std::size_t, const std::string&) {});

    parser.magic_callback([] {});
    parser.format_callback(
        [](pcl::io::ply::format_type, const std::string&) {});
    parser.comment_callback([](const std::string&) {});
    parser.obj_info_callback([](const std::string&) {});

    // Element definition: must match the parser's expected signature.
    parser.element_definition_callback(
        [&consumer](const std::string& element_name, std::size_t count) {
          return consumer.element_definition_callback(element_name, count);
        });

    // Scalar property definition callbacks: register per-type via the
    // parser's scalar_property_definition_callbacks setter. We build the
    // callbacks container and hand it over, using the parser's own helper
    // so we never touch boost::fusion / at<> template machinery directly.
    {
      pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type
          scalar_cbs;

      // The container stores one callback-generator per scalar type. We set
      // them through the ply_parser's templated at<> member (the one the
      // compiler suggested), which returns the stored std::function by ref.
      parser.ply_parser::at<pcl::io::ply::int8>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::int8>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::int16>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::int16>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::int32>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::int32>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::uint8>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::uint8>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::uint16>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::uint16>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::uint32>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::uint32>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::float32>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::float32>(e, p);
          };
      parser.ply_parser::at<pcl::io::ply::float64>(scalar_cbs) =
          [&consumer](const std::string& e, const std::string& p) {
            return consumer.scalar_property_definition_callback<pcl::io::ply::float64>(e, p);
          };

      parser.scalar_property_definition_callbacks(scalar_cbs);
    }

    parser.parse(filename);
  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}