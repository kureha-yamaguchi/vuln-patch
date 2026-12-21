#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/NTLMCredentials.h"
#include "Poco/Net/SMTPClientSession.h"
#include "Poco/Net/ServerSocket.h"
#include "Poco/Net/SocketAddress.h"
#include "Poco/Net/StreamSocket.h"
#include "Poco/Timespan.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <thread>
#include <vector>

namespace {

template <int N> struct Priority : Priority<N - 1> {};
template <> struct Priority<0> {};

// Poco versions differ in the argument order of SMTP login. Select a
// declared overload at compile time; every candidate requests NTLM.
template <class Session>
auto loginNTLM(Session& session, const std::string& user,
               const std::string& password, Priority<2>)
    -> decltype(session.login("localhost", Session::AUTH_NTLM,
                              user, password), void()) {
  session.login("localhost", Session::AUTH_NTLM, user, password);
}

template <class Session>
auto loginNTLM(Session& session, const std::string& user,
               const std::string& password, Priority<1>)
    -> decltype(session.login("localhost", user, password,
                              Session::AUTH_NTLM), void()) {
  session.login("localhost", user, password, Session::AUTH_NTLM);
}

template <class Session>
auto loginNTLM(Session& session, const std::string& user,
               const std::string& password, Priority<0>)
    -> decltype(session.login(Session::AUTH_NTLM, user, password), void()) {
  session.login(Session::AUTH_NTLM, user, password);
}

bool sendReply(Poco::Net::StreamSocket& socket, const std::string& reply) {
  std::size_t sent = 0;
  while (sent < reply.size()) {
    int n = socket.sendBytes(reply.data() + sent,
                             static_cast<int>(reply.size() - sent));
    if (n <= 0) return false;
    sent += static_cast<std::size_t>(n);
  }
  return true;
}

bool readLine(Poco::Net::StreamSocket& socket, std::string& line) {
  line.clear();
  for (std::size_t i = 0; i < 2048; ++i) {
    char ch;
    if (socket.receiveBytes(&ch, 1) != 1) return false;
    if (ch == '\n') return true;
    if (ch != '\r') line.push_back(ch);
  }
  return false;
}

void serveSMTP(Poco::Net::ServerSocket& listener,
               const std::string& challenge) {
  try {
    Poco::Net::StreamSocket socket = listener.acceptConnection();
    socket.setReceiveTimeout(Poco::Timespan(0, 20000));

    if (!sendReply(socket, "220 localhost ESMTP\r\n")) return;

    std::string line;
    for (int i = 0; i < 6 && readLine(socket, line); ++i) {
      if (line.compare(0, 4, "EHLO") == 0 ||
          line.compare(0, 4, "HELO") == 0) {
        if (!sendReply(socket,
                       "250-localhost\r\n250-AUTH NTLM\r\n250 OK\r\n"))
          return;
      } else if (line.compare(0, 9, "AUTH NTLM") == 0) {
        if (line.size() <= 9) {
          if (!sendReply(socket, "334 \r\n") || !readLine(socket, line))
            return;
        }
        if (!sendReply(socket, "334 " + challenge + "\r\n")) return;
        if (readLine(socket, line)) sendReply(socket, "535 Authentication failed\r\n");
        return;
      } else {
        if (!sendReply(socket, "500 Command not supported\r\n")) return;
      }
    }
  } catch (const std::exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 2048) return 0;

  // Preserve the reference target's byte-for-byte HTTP response parsing.
  Poco::Net::HTTPResponse response;
  try {
    Poco::MemoryInputStream input(reinterpret_cast<const char*>(data), size);
    response.read(input);
  } catch (const std::exception&) {
    return 0;
  }

  std::string header = response.get("WWW-Authenticate", "");
  std::vector<unsigned char> decoded;
  try {
    if (header.compare(0, 5, "NTLM ") == 0)
      decoded = Poco::Net::NTLMCredentials::fromBase64(header.substr(5));
  } catch (const std::exception&) {
  }

  // Construct a complete Type-2 message. In particular, place the
  // fuzz-derived descriptor in the target-info slot, whose bounds check is
  // separate from the target-name check. For the recorded seed, bytes
  // 12..19 of the decoded token contain its overflowing descriptor.
  std::vector<unsigned char> challenge(56, 0);
  const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  std::copy(signature, signature + 8, challenge.begin());
  challenge[8] = 2;
  challenge[16] = 48;  // Empty, in-bounds target name.
  challenge[20] = static_cast<unsigned char>(4 | (data[1] & 1));
  challenge[22] = 8;   // NTLMv2 key negotiation.
  for (std::size_t i = 0; i < 8; ++i)
    challenge[24 + i] = data[(i + 2) % size];

  for (std::size_t i = 0; i < 8; ++i)
    challenge[40 + i] =
        decoded.size() >= 20 ? decoded[12 + i] : data[(i + 10) % size];

  if (decoded.size() >= 32)
    std::copy(decoded.begin() + 24, decoded.begin() + 32,
              challenge.begin() + 12);

  const std::size_t payloadSize = std::min<std::size_t>(size, 64);
  challenge.insert(challenge.end(), data, data + payloadSize);

  std::string token;
  try {
    token = Poco::Net::NTLMCredentials::toBase64(challenge);
  } catch (const std::exception&) {
    return 0;
  }

  // Use the parsed Host value as the actual SMTP identity, exercising the
  // library's username/domain handling before the challenge is delivered.
  std::string identity = response.get(Poco::Net::HTTPRequest::HOST, "user");
  if (identity.empty()) identity = "user";
  std::string username;
  std::string domain;
  Poco::Net::NTLMCredentials::splitUsername(identity, username, domain);
  if (username.empty()) username = "user";

  try {
    Poco::Net::ServerSocket listener(
        Poco::Net::SocketAddress("127.0.0.1", 0));
    std::thread server([&] { serveSMTP(listener, token); });

    try {
      Poco::Net::SMTPClientSession session(
          "127.0.0.1", listener.address().port());
      session.open();
      loginNTLM(session, username, "password", Priority<2>{});
    } catch (const std::exception&) {
    }

    server.join();
  } catch (const std::exception&) {
  }

  // Retain the original seed-to-API mapping as an anchor, after the SMTP
  // route has received its independently constructed challenge.
  try {
    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));
    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception&) {
  }

  return 0;
}