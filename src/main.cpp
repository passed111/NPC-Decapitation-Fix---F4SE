#include "F4SE/F4SE.h"
#include "RE/Fallout.h"
#include "REL/ASM.h"

#include <REX/REX.h>

#include <Windows.h>
#include <atomic>
#include <cstdio>
#include <cstring>

#undef ERROR

namespace
{
	constexpr bool kFixEnabled = true;
	constexpr int  kLogLimit = 20;

	using DismemberLimbsFn = void(RE::Actor*, void*, void*, std::uint32_t, bool, bool, bool);
	void*          g_trampDL = nullptr;
	std::uintptr_t g_addrDL = 0;

	const char* ActorName(RE::Actor* a_actor)
	{
		if (!a_actor) return "(null)";
		if (auto* npc = a_actor->GetNPC()) {
			if (const char* full = npc->GetFullName()) return full;
		}
		return "(unnamed)";
	}

	bool ShouldBlock(RE::Actor* a_actor)
	{
		if (!a_actor) return false;
		if (a_actor->boolFlags.any(RE::Actor::BOOL_FLAGS::kEssential)) return true;

		bool prot = a_actor->boolFlags.any(RE::Actor::BOOL_FLAGS::kProtected);
		if (!prot) {
			if (auto* npc = a_actor->GetNPC(); npc && npc->IsProtected()) prot = true;
		}
		if (!prot) return false;

		return !a_actor->IsDead(false);
	}

	void Hook_DismemberLimbs(RE::Actor* a_actor, void* a_p2, void* a_p3, std::uint32_t a_p4,
							 bool a_p5, bool a_p6, bool a_p7)
	{
		static std::atomic<int> s_hits{ 0 };
		const int               n = ++s_hits;

		if (a_actor && kFixEnabled && ShouldBlock(a_actor)) {
			REX::INFO("[Decap] BLOCKED actor=0x{:08X} \"{}\" ess={} prot={} dead={}",
				a_actor->GetFormID(), ActorName(a_actor),
				a_actor->boolFlags.any(RE::Actor::BOOL_FLAGS::kEssential) ? 1 : 0,
				a_actor->boolFlags.any(RE::Actor::BOOL_FLAGS::kProtected) ? 1 : 0,
				a_actor->IsDead(false) ? 1 : 0);
			return;
		}

		if (n <= kLogLimit) {
			REX::INFO("[Decap] pass #{} actor={} refID=0x{:08X}",
				n, a_actor ? ActorName(a_actor) : "<null>", a_actor ? a_actor->GetFormID() : 0);
		}

		if (g_trampDL) {
			reinterpret_cast<DismemberLimbsFn*>(g_trampDL)(a_actor, a_p2, a_p3, a_p4, a_p5, a_p6, a_p7);
		}
	}

	std::size_t DecodeInstrLen(const std::uint8_t* p)
	{
		const std::uint8_t b0 = p[0], b1 = p[1], b2 = p[2], b3 = p[3];

		if (b0 >= 0x50 && b0 <= 0x5F) return 1;
		if (b0 == 0x41 && b1 >= 0x50 && b1 <= 0x5F) return 2;
		if (b0 == 0x48 && b1 == 0x8B && (b2 == 0xC4 || b2 == 0xEC || b2 == 0xD4)) return 3;
		if (b0 == 0x4C && b1 == 0x8B && b2 == 0xDC) return 3;
		if ((b0 == 0x48 || b0 == 0x4C || b0 == 0x44) && b1 == 0x89 &&
			(b2 & 0xC7) == 0x44 && b3 == 0x24) return 5;
		if (b0 == 0x48 && b1 == 0x8B && (b2 & 0xC7) == 0x44 && b3 == 0x24) return 5;
		if (b0 == 0x48 && b1 == 0x8D && (b2 & 0xC7) == 0x44 && b3 == 0x24) return 5;
		if (b0 == 0x48 && b1 == 0x8D && (b2 & 0xC7) == 0x84 && b3 == 0x24) return 8;
		if (b0 == 0x48 && b1 == 0x83 && (b2 == 0xEC || b2 == 0xC4)) return 4;
		if (b0 == 0x48 && b1 == 0x81 && (b2 == 0xEC || b2 == 0xC4)) return 7;
		if (b0 == 0x48 && b1 == 0x85 && (b2 & 0xC0) == 0xC0) return 3;
		if (b0 == 0x48 && b1 == 0x89 && (b2 & 0xC0) == 0x40) {
			const std::uint8_t rm = b2 & 0x07;
			if (rm == 0x00 || rm == 0x05) return 4;
		}
		if (b0 == 0x74 || b0 == 0x75 || b0 == 0xEB) return 2;
		if (b0 == 0x0F && b1 == 0xB6 && (b2 & 0xC0) == 0xC0) return 3;
		return 0;
	}

	std::size_t PrologueOverwriteLen(std::uintptr_t a_addr)
	{
		constexpr std::size_t kNeed = 14;
		const auto*           p = reinterpret_cast<const std::uint8_t*>(a_addr);
		std::size_t           total = 0;
		while (total < kNeed) {
			const std::size_t len = DecodeInstrLen(p + total);
			if (len == 0) return 0;
			total += len;
			if (total > 40) return 0;
		}
		return total;
	}

	void PrologueHex(std::uintptr_t a_addr, int a_count, char* a_out, int a_size)
	{
		a_out[0] = '\0';
		char        tmp[8]{};
		const auto* p = reinterpret_cast<const std::uint8_t*>(a_addr);
		__try {
			for (int i = 0; i < a_count; ++i) {
				std::snprintf(tmp, sizeof(tmp), "%02X ", p[i]);
				const std::size_t used = std::strlen(a_out);
				if (used + 3 >= static_cast<std::size_t>(a_size)) break;
				std::memcpy(a_out + used, tmp, 3);
				a_out[used + 3] = '\0';
			}
		} __except (EXCEPTION_EXECUTE_HANDLER) {
			std::snprintf(a_out, static_cast<std::size_t>(a_size), "<read failed>");
		}
	}

	bool PrologueIsSafe(std::uintptr_t a_addr, std::size_t a_len)
	{
		const auto* p = reinterpret_cast<const std::uint8_t*>(a_addr);
		__try {
			for (std::size_t i = 0; i < a_len; ++i) {
				const std::uint8_t b = p[i];
				if (b == 0xE8 || b == 0xE9 || b == 0xEB) return false;
				if (b >= 0x70 && b <= 0x7F) return false;
				if (b == 0x0F && i + 1 < a_len && p[i + 1] >= 0x80 && p[i + 1] <= 0x8F) return false;
			}
		} __except (EXCEPTION_EXECUTE_HANDLER) {
			return false;
		}
		return true;
	}

	void* InstallHook(std::uintptr_t a_addr, void* a_hookFn, const char* a_name)
	{
		const std::size_t n = PrologueOverwriteLen(a_addr);
		if (n == 0) {
			char hex[160]{};
			PrologueHex(a_addr, 32, hex, sizeof(hex));
			REX::ERROR("[Decap] {} prologue not decodable, hook skipped", a_name);
			REX::ERROR("[Decap] {} prologue[32] = {}", a_name, hex);
			return nullptr;
		}
		if (!PrologueIsSafe(a_addr, n)) {
			char hex[160]{};
			PrologueHex(a_addr, 32, hex, sizeof(hex));
			REX::ERROR("[Decap] {} prologue has relative branch/rIP-relative, hook skipped", a_name);
			REX::ERROR("[Decap] {} prologue[32] = {}", a_name, hex);
			return nullptr;
		}

		auto& tramp = REL::GetTrampoline();
		void* stub = tramp.allocate(n + sizeof(REL::ASM::JMP14));
		if (!stub) {
			REX::ERROR("[Decap] {} trampoline alloc failed", a_name);
			return nullptr;
		}
		std::memcpy(stub, reinterpret_cast<const void*>(a_addr), n);
		REL::ASM::JMP14 jmpBack(a_addr + n);
		std::memcpy(static_cast<std::byte*>(stub) + n, &jmpBack, sizeof(jmpBack));

		REL::ASM::JMP14 jmpHook(reinterpret_cast<std::uintptr_t>(a_hookFn));
		std::byte        patch[40];
		std::memcpy(patch, &jmpHook, sizeof(jmpHook));
		std::memset(patch + sizeof(jmpHook), 0x90, n - sizeof(jmpHook));

		REL::WriteSafe(a_addr, patch, n);
		std::atomic_thread_fence(std::memory_order_seq_cst);

		REX::INFO("[Decap] {} hooked @ 0x{:016X} (overwrite {} bytes)", a_name, a_addr, n);
		return stub;
	}

	void InstallHooks()
	{
		static const REL::VariantID kIDDismember{ 348276, 2230058, 2230058 };
		g_addrDL = kIDDismember.address();
		if (!g_addrDL) {
			REX::ERROR("[Decap] Actor::DismemberLimbs NOT resolved - nothing will be blocked");
			return;
		}
		REX::INFO("[Decap] Actor::DismemberLimbs @ 0x{:016X}", g_addrDL);

		g_trampDL = InstallHook(g_addrDL, &Hook_DismemberLimbs, "Actor::DismemberLimbs");

		if (!g_trampDL) {
			REX::ERROR("[Decap] NO HOOK INSTALLED - nothing will be blocked");
		}
	}
}

F4SE_PLUGIN_QUERY(const F4SE::QueryInterface* a_f4se, F4SE::PluginInfo* a_info)
{
	if (const auto data = F4SE::PluginVersionData::GetSingleton()) {
		a_info->infoVersion = F4SE::PluginInfo::kVersion;
		a_info->name = data->GetPluginName().data();
		a_info->version = data->GetPluginVersion().pack();
	}

	const auto ver = a_f4se->RuntimeVersion();
	if (ver < REL::Version(F4SE::RUNTIME_1_10_163)) {
		REX::ERROR("unsupported runtime version {}", ver);
		return false;
	}
	return true;
}

F4SE_PLUGIN_LOAD(const F4SE::LoadInterface* a_f4se)
{
	F4SE::InitInfo initInfo{};
	initInfo.trampoline = true;
	initInfo.trampolineSize = 256;
	F4SE::Init(a_f4se, initInfo);

	REX::INFO("[Decap] === NoEssentialDecapitation ===");
	REX::INFO("[Decap] block alive Essential / Protected from being dismembered");

	InstallHooks();

	return true;
}
