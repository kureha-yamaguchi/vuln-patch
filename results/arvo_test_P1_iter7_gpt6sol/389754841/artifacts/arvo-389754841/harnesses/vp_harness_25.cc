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
#include <string>
#include <thread>
#include <vector>

namespace {

std::string readLine(Poco::Net::StreamSocket& socket)
{
	std::string line;
	for (std::size_t i = 0; i < 1024; ++i)
	{
		char ch;
		if (socket.receiveBytes(&ch, 1) != 1) break;
		if (ch == '\n') break;
		line += ch;
	}
	return line;
}

void sendLine(Poco::Net::StreamSocket& socket, const std::string& text)
{
	std::size_t sent = 0;
	while (sent < text.size())
	{
		int n = socket.sendBytes(text.data() + sent,
			static_cast<int>(text.size() - sent));
		if (n <= 0) return;
		sent += static_cast<std::size_t>(n);
	}
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 20 || size > 4096) return 0;

	try
	{
		// Preserve the reference target's input-to-response mapping for the
		// recorded HTTP-shaped seed. Its NTLM token supplies descriptor bytes.
		std::vector<unsigned char> decoded;
		try
		{
			Poco::MemoryInputStream stream(
				reinterpret_cast<const char*>(data), size);
			Poco::Net::HTTPResponse response;
			response.read(stream);
			auto header = response.find("WWW-Authenticate");
			if (header != response.end() &&
				header->second.compare(0, 5, "NTLM ") == 0)
			{
				decoded = Poco::Net::NTLMCredentials::fromBase64(
					header->second.substr(5));
			}
		}
		catch (const std::exception&)
		{
		}
		if (decoded.size() < 21) return 0;

		// Give SMTP a complete Type-2 envelope. The seed's original target
		// descriptor becomes the independently checked target-info descriptor.
		// Neither its length nor its 32-bit offset is restricted.
		std::vector<unsigned char> challenge(48, 0);
		const unsigned char signature[] = {
			'N', 'T', 'L', 'M', 'S', 'S', 'P', 0
		};
		std::copy(signature, signature + 8, challenge.begin());
		challenge[8] = 2;

		// The decoded Type-2 message-type bytes also control the target
		// descriptor. For the seed they select an in-bounds two-byte target;
		// mutations can change both its length and offset.
		std::copy(decoded.begin() + 8, decoded.begin() + 12,
			challenge.begin() + 12);
		std::copy(decoded.begin() + 8, decoded.begin() + 12,
			challenge.begin() + 16);

		challenge[20] = static_cast<unsigned char>(
			0x04 | (decoded[20] & 0x01)); // target present; Unicode if selected
		challenge[22] = 0x08; // NTLM2 key
		std::copy(decoded.begin(), decoded.begin() + 8,
			challenge.begin() + 24);
		std::copy(decoded.begin() + 12, decoded.begin() + 20,
			challenge.begin() + 40);
		const size_t payloadSize = std::min(size, size_t(512));
		challenge.insert(challenge.end(), data, data + payloadSize);
		const std::string token =
			Poco::Net::NTLMCredentials::toBase64(challenge);

		// Construct the Type-1 signature through the public NTLM API and use
		// it to validate the client's first SMTP AUTH response.
		std::string account(reinterpret_cast<const char*>(data),
			std::min(size, size_t(48)));
		std::string username, domain;
		Poco::Net::NTLMCredentials::splitUsername(
			account, username, domain);
		Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
		negotiate.domain = domain;
		const auto type1 =
			Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate);
		if (type1.size() < 8) return 0;

		Poco::Net::ServerSocket server(
			Poco::Net::SocketAddress("127.0.0.1", 0));
		const auto port = server.address().port();

		std::thread peer([&] {
			try
			{
				Poco::Net::StreamSocket socket =
					server.acceptConnection();
				socket.setReceiveTimeout(Poco::Timespan(0, 100000));
				sendLine(socket, "220 localhost ESMTP\r\n");

				std::string command = readLine(socket);
				if (command.compare(0, 4, "EHLO") == 0 ||
					command.compare(0, 4, "HELO") == 0)
				{
					sendLine(socket,
						"250-localhost\r\n250 AUTH NTLM\r\n");
					command = readLine(socket);
				}
				if (command.compare(0, 9, "AUTH NTLM") != 0) return;

				std::string firstToken;
				if (command.size() > 10 && command[9] == ' ')
					firstToken = command.substr(10);
				else
				{
					sendLine(socket, "334 \r\n");
					firstToken = readLine(socket);
				}
				if (!firstToken.empty() && firstToken.back() == '\r')
					firstToken.pop_back();

				const auto first = Poco::Net::NTLMCredentials::fromBase64(
					firstToken);
				if (first.size() < 8 ||
					!std::equal(type1.begin(), type1.begin() + 8,
						first.begin()))
					return;

				sendLine(socket, "334 " + token + "\r\n");
			}
			catch (const std::exception&)
			{
			}
		});

		try
		{
			Poco::Net::SMTPClientSession session("127.0.0.1", port);
			session.open();
			session.login(Poco::Net::SMTPClientSession::AUTH_NTLM,
				username, "password");
		}
		catch (const std::exception&)
		{
		}
		peer.join();
	}
	catch (const std::exception&)
	{
	}
	return 0;
}