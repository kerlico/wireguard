#pragma once

// The SDK owns the user-space stack shared by tunnel protocols.

#include "kerlico/ip_stack/ip_stack.hpp"

namespace kerlico::wg::stack {
using namespace kerlico::ip_stack;
}  // namespace kerlico::wg::stack
