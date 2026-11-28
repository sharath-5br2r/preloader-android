#include <memory>
#include <mutex>
#include <set>
#include <unordered_map>

#if defined(__arm__) || defined(__aarch64__)
#include "pl/Gloss.h"
#else
#include "funchook.h"
#endif
#include "pl/memory/Hook.hpp"

namespace pl::memory {

struct HookElement {
  FuncPtr detour{};
  FuncPtr *originalFunc{};
  int priority{};
  int id{};

  bool operator<(const HookElement &o) const noexcept {
    if (priority != o.priority) {
      return priority < o.priority;
    }
    return id < o.id;
  }
};

struct HookData {
  FuncPtr target{};
  FuncPtr origin{};
  FuncPtr start{};
#if defined(__arm__) || defined(__aarch64__)
  GHook glossHandle{};
#else
  funchook_t *funchookHandle{nullptr};
#endif
  int counter{};
  std::set<HookElement> chain;

  ~HookData() {
#if defined(__arm__) || defined(__aarch64__)
    if (glossHandle) {
      GlossHookDelete(glossHandle);
    }
#else
    if (funchookHandle) {
      funchook_uninstall(funchookHandle, 0);
      funchook_destroy(funchookHandle);
    }
#endif
  }

  int nextId() noexcept { return ++counter; }

  void rebuildChain() {
#if defined(__arm__) || defined(__aarch64__)
    FuncPtr *prev = nullptr;
    for (auto &e : chain) {
      if (!prev) {
        start = e.detour;
        prev = e.originalFunc;
        *prev = origin;
      } else {
        *prev = e.detour;
        prev = e.originalFunc;
      }
    }

    if (prev) {
      *prev = origin;
    } else {
      start = origin;
    }

    if (glossHandle) {
      GlossHookReplaceNewFunc(glossHandle, start);
    }
#else
    if (funchookHandle) {
      funchook_uninstall(funchookHandle, 0);
      funchook_destroy(funchookHandle);
      funchookHandle = nullptr;
    }

    if (chain.empty()) {
      start = origin;
      return;
    }

    FuncPtr *prev = nullptr;
    for (auto &e : chain) {
      if (!prev) {
        start = e.detour;
        prev = e.originalFunc;
      } else {
        *prev = e.detour;
        prev = e.originalFunc;
      }
    }

    void *origPtr = reinterpret_cast<void *>(target);
    funchook_t *fh = funchook_create();
    if (fh) {
      if (funchook_prepare(fh, &origPtr, reinterpret_cast<void *>(start)) == 0 &&
          funchook_install(fh, 0) == 0) {
        origin = reinterpret_cast<FuncPtr>(origPtr);
        funchookHandle = fh;
      } else {
        funchook_destroy(fh);
        origin = target;
      }
    } else {
      origin = target;
    }
    if (prev) {
      *prev = origin;
    }
#endif
  }
};

std::unordered_map<FuncPtr, std::shared_ptr<HookData>> &hooks() {
  static std::unordered_map<FuncPtr, std::shared_ptr<HookData>> m;
  return m;
}

std::mutex mtx;

int hook(FuncPtr target, FuncPtr detour, FuncPtr *original,
         HookPriority priority) {
  if (!target || !detour || !original) {
    return -1;
  }

#if defined(__arm__) || defined(__aarch64__)
  static bool inited = false;
  if (!inited) {
    GlossInit(true);
    inited = true;
  }
#endif

  std::lock_guard<std::mutex> lock(mtx);
  auto &map = hooks();
  auto it = map.find(target);

  if (it != map.end()) {
    auto h = it->second;
    h->chain.insert(
        {detour, original, static_cast<int>(priority), h->nextId()});
    h->rebuildChain();
    return 0;
  }

  auto h = std::make_shared<HookData>();
  h->target = target;
  h->origin = target;

#if defined(__arm__) || defined(__aarch64__)
  h->glossHandle = GlossHook(reinterpret_cast<void *>(target),
                             reinterpret_cast<void *>(detour),
                             reinterpret_cast<void **>(&h->origin));
  if (!h->glossHandle) {
    return -1;
  }

  h->chain.insert({detour, original, static_cast<int>(priority), h->nextId()});
  h->rebuildChain();
#else
  h->chain.insert({detour, original, static_cast<int>(priority), h->nextId()});
  h->rebuildChain();
  if (!h->funchookHandle) {
    return -1;
  }
#endif
  map[target] = h;
  return 0;
}

bool unhook(FuncPtr target, FuncPtr detour) {
  std::lock_guard<std::mutex> lock(mtx);
  auto &map = hooks();
  auto it = map.find(target);
  if (it == map.end()) {
    return false;
  }

  auto &h = it->second;
  bool removed = false;
  for (auto eit = h->chain.begin(); eit != h->chain.end(); ++eit) {
    if (eit->detour == detour) {
      h->chain.erase(eit);
      removed = true;
      break;
    }
  }

  if (!removed) {
    return false;
  }

  if (h->chain.empty()) {
    map.erase(it);
  } else {
    h->rebuildChain();
  }
  return true;
}

} // namespace pl::memory
