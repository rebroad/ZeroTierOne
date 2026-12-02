#ifndef ZT_WORLDJSON_HPP
#define ZT_WORLDJSON_HPP

#include "Utils.hpp"
#include "World.hpp"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <vector>

namespace ZeroTier {

inline nlohmann::json worldToJson(const World& world)
{
	char tmp[4096];
	std::snprintf(tmp, sizeof(tmp), "%016llx", static_cast<unsigned long long>(world.id()));
	nlohmann::json moon = nlohmann::json::object();
	moon["id"] = tmp;
	moon["timestamp"] = world.timestamp();
	moon["signature"] = Utils::hex(world.signature().data, ZT_ECC_SIGNATURE_LEN, tmp);
	moon["updatesMustBeSignedBy"] = Utils::hex(world.updatesMustBeSignedBy().data, ZT_ECC_PUBLIC_KEY_SET_LEN, tmp);
	nlohmann::json roots = nlohmann::json::array();
	for (const World::Root& root : world.roots()) {
		nlohmann::json entry = nlohmann::json::object();
		entry["identity"] = root.identity.toString(false, tmp);
		nlohmann::json endpoints = nlohmann::json::array();
		for (const InetAddress& endpoint : root.stableEndpoints)
			endpoints.push_back(endpoint.toString(tmp));
		entry["stableEndpoints"] = endpoints;
		roots.push_back(entry);
	}
	moon["roots"] = roots;
	moon["waiting"] = false;
	return moon;
}

}

#endif
