// SPDX-License-Identifier: MIT

//! Value types of the LDAP client API (RFC 4511).

const std = @import("std");
const controls = @import("controls.zig");

pub const Control = controls.Control;

/// SearchRequest.scope (RFC 4511 §4.5.1).
pub const Scope = enum(u8) {
    base_object = 0,
    single_level = 1,
    whole_subtree = 2,
};

/// LDAPResult.resultCode (RFC 4511 §4.1.9). Non-exhaustive: a server may send
/// any value, including codes of extensions this module does not name.
pub const ResultCode = enum(u32) {
    success = 0,
    operations_error = 1,
    protocol_error = 2,
    time_limit_exceeded = 3,
    size_limit_exceeded = 4,
    compare_false = 5,
    compare_true = 6,
    auth_method_not_supported = 7,
    stronger_auth_required = 8,
    referral = 10,
    admin_limit_exceeded = 11,
    unavailable_critical_extension = 12,
    confidentiality_required = 13,
    sasl_bind_in_progress = 14,
    no_such_attribute = 16,
    undefined_attribute_type = 17,
    inappropriate_matching = 18,
    constraint_violation = 19,
    attribute_or_value_exists = 20,
    invalid_attribute_syntax = 21,
    no_such_object = 32,
    alias_problem = 33,
    invalid_dn_syntax = 34,
    alias_dereferencing_problem = 36,
    inappropriate_authentication = 48,
    invalid_credentials = 49,
    insufficient_access_rights = 50,
    busy = 51,
    unavailable = 52,
    unwilling_to_perform = 53,
    loop_detect = 54,
    naming_violation = 64,
    object_class_violation = 65,
    not_allowed_on_non_leaf = 66,
    not_allowed_on_rdn = 67,
    entry_already_exists = 68,
    object_class_mods_prohibited = 69,
    affects_multiple_dsas = 71,
    other = 80,
    _,

    /// The name RFC 4511 §4.1.9 gives the code (`"invalidCredentials"`), or
    /// `"unknown"` for a value it does not define.
    pub fn name(c: ResultCode) []const u8 {
        return switch (c) {
            .success => "success",
            .operations_error => "operationsError",
            .protocol_error => "protocolError",
            .time_limit_exceeded => "timeLimitExceeded",
            .size_limit_exceeded => "sizeLimitExceeded",
            .compare_false => "compareFalse",
            .compare_true => "compareTrue",
            .auth_method_not_supported => "authMethodNotSupported",
            .stronger_auth_required => "strongerAuthRequired",
            .referral => "referral",
            .admin_limit_exceeded => "adminLimitExceeded",
            .unavailable_critical_extension => "unavailableCriticalExtension",
            .confidentiality_required => "confidentialityRequired",
            .sasl_bind_in_progress => "saslBindInProgress",
            .no_such_attribute => "noSuchAttribute",
            .undefined_attribute_type => "undefinedAttributeType",
            .inappropriate_matching => "inappropriateMatching",
            .constraint_violation => "constraintViolation",
            .attribute_or_value_exists => "attributeOrValueExists",
            .invalid_attribute_syntax => "invalidAttributeSyntax",
            .no_such_object => "noSuchObject",
            .alias_problem => "aliasProblem",
            .invalid_dn_syntax => "invalidDNSyntax",
            .alias_dereferencing_problem => "aliasDereferencingProblem",
            .inappropriate_authentication => "inappropriateAuthentication",
            .invalid_credentials => "invalidCredentials",
            .insufficient_access_rights => "insufficientAccessRights",
            .busy => "busy",
            .unavailable => "unavailable",
            .unwilling_to_perform => "unwillingToPerform",
            .loop_detect => "loopDetect",
            .naming_violation => "namingViolation",
            .object_class_violation => "objectClassViolation",
            .not_allowed_on_non_leaf => "notAllowedOnNonLeaf",
            .not_allowed_on_rdn => "notAllowedOnRDN",
            .entry_already_exists => "entryAlreadyExists",
            .object_class_mods_prohibited => "objectClassModsProhibited",
            .affects_multiple_dsas => "affectsMultipleDSAs",
            .other => "other",
            _ => "unknown",
        };
    }
};

/// SearchRequest.derefAliases (RFC 4511 §4.5.1.3): when the server follows an
/// alias entry (`alias` objectClass, `aliasedObjectName`) to its target.
pub const DerefAliases = enum(u8) {
    /// Aliases are returned as the entries they are (libldap's, go-ldap's
    /// and ldap3's default).
    never = 0,
    /// Aliases below the base are followed while searching, the base's own is not.
    in_searching = 1,
    /// Only an alias that is the base object is followed.
    finding_base_obj = 2,
    always = 3,
};

/// An LDAPResult (RFC 4511 §4.1.9). The strings are borrowed; who owns them
/// depends on where the value came from (see `Client.bindSimple` and
/// `SearchResult`).
pub const LdapResult = struct {
    code: ResultCode,
    matched_dn: []const u8,
    diagnostic: []const u8,
    /// The `referral` URLs of the result (RFC 4511 §4.1.10; the `referral`
    /// code, or a `noSuchObject` the server could answer with a referral):
    /// LDAP URLs of other servers that may hold the entry. Filled by
    /// `Client.search` only (in the `SearchResult`'s arena); a bind result
    /// leaves it empty. The client never follows them.
    referrals: []const []const u8 = &.{},
};

pub const Attribute = struct {
    type: []const u8,
    values: []const []const u8,
};

pub const Entry = struct {
    dn: []const u8,
    attributes: []const Attribute,

    /// The values of the attribute whose type equals `t`, compared ASCII
    /// case-insensitively, or null. Option suffixes (`cn;lang-fr`) are part
    /// of the type and must be given in `t`.
    pub fn values(e: Entry, t: []const u8) ?[]const []const u8 {
        for (e.attributes) |a| {
            if (std.ascii.eqlIgnoreCase(a.type, t)) return a.values;
        }
        return null;
    }
};

pub const SearchRequest = struct {
    base: []const u8,
    scope: Scope,
    /// RFC 4515 string.
    filter: []const u8 = "(objectClass=*)",
    /// Empty = all user attributes (RFC 4511 §4.5.1.8).
    attributes: []const []const u8 = &.{},
    /// Most entries the server is asked to return; 0 = no limit. Sent, and
    /// enforced by the server (`size_limit_exceeded` in `done`); the client's
    /// own bound is `Client.max_result_size`. At most 2^31 - 1, the
    /// protocol's INTEGER range (RFC 4511 §4.5.1.4).
    size_limit: u31 = 0,
    /// Seconds the server may spend; 0 = no limit. At most 2^31 - 1
    /// (§4.5.1.5).
    time_limit_s: u31 = 0,
    types_only: bool = false,
    /// Whether the server follows aliases while searching (§4.5.1.3).
    deref_aliases: DerefAliases = .never,
    /// Request controls (RFC 4511 §4.1.11), sent after the SearchRequest.
    controls: []const Control = &.{},
};
