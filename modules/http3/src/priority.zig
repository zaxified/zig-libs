// SPDX-License-Identifier: MIT

//! RFC 9218 as `http` has it: the same for HTTP/2.

const shared = @import("http").priority;

pub const Priority = shared.Priority;
pub const Rank = shared.Rank;
pub const parse = shared.parse;
pub const format = shared.format;
pub const max_formatted_len = shared.max_formatted_len;
