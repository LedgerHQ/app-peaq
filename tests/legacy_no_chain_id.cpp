/*******************************************************************************
 *   (c) 2026 Zondax AG
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 ********************************************************************************/

// A pre-EIP-155 legacy transaction has only six RLP fields and no chain ID, so
// its signature is valid on every EVM chain, including Ethereum mainnet with the
// same key. It must be refused (PEAQ-101).

#include <gtest/gtest.h>
#include <hexutils.h>

#include <cstring>

#include "parser.h"
#include "evm/parser_evm.h"

namespace {

parser_error_t parseEth(const char *hex) {
    uint8_t buffer[512] = {0};
    const uint16_t len = parseHexString(buffer, sizeof(buffer), hex);
    parser_context_t ctx{};
    return parser_parse_eth(&ctx, buffer, len);
}

}  // namespace

// RLP list [nonce 0, gasPrice 1, gasLimit 21000, to (20 bytes), value 0, data
// empty] with no chain ID, r or s.
TEST(LegacyNoChainId, PreEip155TxIsRefused) {
    const char *noChainId = "dc800182520894a810acb7ccdc4ed824b952be940d6392434672cf8080";
    EXPECT_EQ(parseEth(noChainId), parser_invalid_chain_id);
}
