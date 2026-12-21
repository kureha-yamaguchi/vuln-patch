#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/SevenZip/Archive.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <iterator>
#include <vector>

using namespace Poco;

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

static void put32(std::vector<unsigned char>& out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<unsigned char>(value >> (8 * i)));
}

static void put64(std::vector<unsigned char>& out, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i)
    out.push_back(static_cast<unsigned char>(value >> (8 * i)));
}

static uint32_t crc32(const std::vector<unsigned char>& bytes) {
  uint32_t crc = 0xffffffffu;
  for (unsigned char byte : bytes) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
  }
  return ~crc;
}

// The generated property sizes are small, but use the 7z variable-length
// integer encoding so mutations can vary the entire name-record length.
static void put7zNumber(std::vector<unsigned char>& out, uint64_t value) {
  for (unsigned count = 0; count < 8; ++count) {
    if (value < (uint64_t{1} << (7 + 7 * count))) {
      const unsigned prefix = count ? (0xffu << (8 - count)) & 0xffu : 0;
      out.push_back(static_cast<unsigned char>(
          prefix | (value >> (8 * count))));
      for (unsigned i = 0; i < count; ++i)
        out.push_back(static_cast<unsigned char>(value >> (8 * i)));
      return;
    }
  }
  out.push_back(0xff);
  put64(out, value);
}

static std::vector<unsigned char> makeArchive(const uint8_t* data,
                                               size_t size) {
  // One empty-stream entry needs no packed-data streams. The first input byte
  // selects whether its UTF-16 name is terminated, malformed, or absent.
  std::vector<unsigned char> header = {0x01, 0x05, 0x01,
                                       0x0e, 0x01, 0x80};
  if (data[1] & 1) {
    // Mark the empty stream as an empty file rather than a directory.
    header.insert(header.end(), {0x0f, 0x01, 0x80});
  }

  const unsigned mode = data[0] & 3;
  if (mode != 3) {
    std::vector<unsigned char> name;
    name.push_back(0);  // Name property's external-stream flag.
    if (mode != 1) {
      name.insert(name.end(), data + 2, data + size);
      if ((name.size() & 1) == 0) name.push_back(0);
      if (mode == 0) {
        name.push_back(0);
        name.push_back(0);
      }
    }

    header.push_back(0x11);  // kName
    put7zNumber(header, name.size());
    header.insert(header.end(), name.begin(), name.end());
  }

  header.push_back(0);  // End FilesInfo.
  header.push_back(0);  // End Header.

  std::vector<unsigned char> start;
  put64(start, 0);  // Next header immediately follows the start header.
  put64(start, header.size());
  put32(start, crc32(header));

  std::vector<unsigned char> archive = {
      0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04};
  put32(archive, crc32(start));
  archive.insert(archive.end(), start.begin(), start.end());
  archive.insert(archive.end(), header.begin(), header.end());
  return archive;
}

template <class A>
auto enumerateArchive(A& archive, int)
    -> decltype(archive.begin(), archive.end(), void()) {
  for (auto it = archive.begin(); it != archive.end(); ++it)
    (void)*it;
}

template <class A>
auto enumerateArchive(A& archive, long)
    -> decltype(std::begin(archive.entries()),
                std::end(archive.entries()), void()) {
  const auto& entries = archive.entries();
  for (const auto& entry : entries)
    (void)entry;
}

template <class A>
void enumerateArchive(A&, ...) {}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Exercise archive opening before the seeded HTTP call can reproduce its
  // existing crash. Keep the constructed archive and its backing input alive
  // together while entries are loaded and enumerated.
  if (size >= 2 && size <= 8192) {
    catchExceptions([&] {
      const std::vector<unsigned char> bytes = makeArchive(data, size);
      MemoryInputStream stream(
          reinterpret_cast<const char*>(bytes.data()), bytes.size());
      SevenZip::Archive archive(stream);
      enumerateArchive(archive, 0);
    });
  }

  // Preserve the reference target's bytes-to-HTTPResponse mapping for the
  // recorded PoC, including its authentication call order.
  catchExceptions([&] {
    MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Net::HTTPResponse response;
    response.read(stream);

    Net::HTTPRequest request(Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Net::HTTPRequest::HOST));

    Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  return 0;
}