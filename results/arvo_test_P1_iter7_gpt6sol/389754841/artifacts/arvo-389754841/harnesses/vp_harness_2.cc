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

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <thread>
#include <vector>

namespace {

template <int N> struct Priority : Priority<N - 1> {};
template <> struct Priority<0> {};

template <class Session>
auto loginNTLM(Session& session, Priority<3>)
    -> decltype(session.login(Session::AUTH_NTLM, std::string(), std::string()), void()) {
  session.login(Session::AUTH_NTLM, "user", "password");
}

template <class Session>
auto loginNTLM(Session& session, Priority<2>)
    -> decltype(session.login(std::string(), std::string(), Session::AUTH_NTLM), void()) {
  session.login("user", "password", Session::AUTH_NTLM);
}

template <class Session>
auto loginNTLM(Session& session, Priority<1>)
    -> decltype(session.login(std::string(), Session::AUTH_NTLM,
                              std::string(), std::string()), void()) {
  session.login("localhost", Session::AUTH_NTLM, "user", "password");
}

template <class Session>
auto loginNTLM(Session& session, Priority<0>)
    -> decltype(session.login(std::string(), std::string(),
                              std::string(), Session::AUTH_NTLM), void()) {
  session.login("localhost", "user", "password", Session::AUTH_NTLM);
}

void sendReply(Poco::Net::StreamSocket& socket, const std::string& reply) {
  std::size_t sent = 0;
  while (sent < reply.size()) {
    int n = socket.sendBytes(reply.data() + sent,
                             static_cast<int>(reply.size() - sent));
    if (n <= 0) return;
    sent += static_cast<std::size_t>(n);
  }
}

void smtpExchange(const std::string& challenge) {
  Poco::Net::ServerSocket listener(
      Poco::Net::SocketAddress("127.0.0.1", 0));
  Poco::Net::StreamSocket client;
  client.connect(Poco::Net::SocketAddress(
      "127.0.0.1", listener.address().port()));

  std::thread server([&] {
    try {
      Poco::Net::StreamSocket peer = listener.acceptConnection();
      peer.setReceiveTimeout(Poco::Timespan(0, 200000));
      sendReply(peer, "220 localhost ESMTP\r\n");

      std::string line;
      char ch;
      unsigned replies = 0;
      while (replies < 8 && peer.receiveBytes(&ch, 1) == 1) {
        if (ch != '\n') {
          if (line.size() < 8192) line += ch;
          continue;
        }
        if (line.compare(0, 4, "EHLO") == 0 ||
            line.compare(0, 4, "HELO") == 0) {
          sendReply(peer, "250-localhost\r\n250 AUTH NTLM\r\n");
        } else if (line.compare(0, 4, "AUTH") == 0 || replies > 0) {
          // Both the inline-negotiate and two-step AUTH NTLM exchanges
          // receive the fuzz-derived Type-2 challenge.
          if (replies < 3)
            sendReply(peer, "334 " + challenge + "\r\n");
          else
            sendReply(peer, "235 Authentication successful\r\n");
          ++replies;
        } else if (line.compare(0, 4, "QUIT") == 0) {
          sendReply(peer, "221 Goodbye\r\n");
          break;
        } else {
          sendReply(peer, "250 OK\r\n");
        }
        line.clear();
      }
    } catch (const std::exception&) {
    }
  });

  try {
    Poco::Net::SMTPClientSession session(client);
    session.open();
    loginNTLM(session, Priority<3>{});
  } catch (const std::exception&) {
  }
  client.close();
  server.join();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 4096) return 0;

  // Preserve the seed's original bytes-to-HTTPResponse mapping. Its
  // WWW-Authenticate value becomes the SMTP server's challenge unchanged.
  std::string token;
  try {
    Poco::MemoryInputStream stream(
        reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);
    auto header = response.find("WWW-Authenticate");
    if (header != response.end()) {
      const std::string& value = header->second;
      std::size_t start = value.find("NTLM ");
      if (start != std::string::npos) {
        start += 5;
        std::size_t end = value.find_first_of(" \t\r\n", start);
        token = value.substr(start, end - start);
      }
    }
  } catch (const std::exception&) {
  }

  if (!token.empty()) {
    try {
      smtpExchange(token);
    } catch (const std::exception&) {
    }
  }

  // A second SMTP exchange explores the independent target-info descriptor.
  // The fixed Type-2 framing reaches its check; descriptor bytes come from
  // the fuzz input without constraining their length or offset.
  try {
    std::vector<unsigned char> decoded;
    if (!token.empty())
      decoded = Poco::Net::NTLMCredentials::fromBase64(token);

    std::vector<unsigned char> challenge(50, 0);
    const char signature[] = "NTLMSSP";
    for (unsigned i = 0; i < 7; ++i)
      challenge[i] = static_cast<unsigned char>(signature[i]);
    challenge[8] = 2;       // Type-2 challenge
    challenge[12] = 2;      // In-bounds target name, including Unicode mode
    challenge[16] = 48;
    challenge[20] = 0x04;   // NEGOTIATE_TARGET
    challenge[22] = 0x08;   // NEGOTIATE_NTLM2_KEY
    if (size && (data[0] & 1)) challenge[20] |= 1;  // Unicode branch
    challenge[48] = 'A';
    challenge[49] = 0;

    for (unsigned i = 0; i < 8; ++i) {
      if (decoded.size() >= 20)
        challenge[40 + i] = decoded[12 + i];
      else if (size >= 8)
        challenge[40 + i] = data[i];
    }
    challenge.insert(challenge.end(), data, data + size);
    smtpExchange(Poco::Net::NTLMCredentials::toBase64(challenge));
  } catch (const std::exception&) {
  }

  return 0;
}