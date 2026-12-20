package dev.tsk.auth.token;

import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.KeyProvider;
import dev.tsk.auth.core.port.TokenService;
import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.*;

/**
 * JWT implementation of TokenService using RSA-256 asymmetric keys.
 *
 * Access tokens  → signed with ACCESS  private key  (kid in header)
 * Refresh tokens → signed with REFRESH private key  (kid in header)
 *
 * Validation reads kid from token header → resolves the right public key from
 * KeyProvider → verifies. Supports multiple kids simultaneously (rotation).
 *
 * Public keys published at /.well-known/jwks.json — gateway validates without
 * calling auth-service.
 *
 * M-1 fix: depends on the KeyProvider port (auth-core), not on KeyGenerationService
 * (auth-autoconfigure) — preserves the hexagonal architecture layering.
 */
public class JwtTokenService implements TokenService {

    private static final String TOKEN_USE_ACCESS  = "access";
    private static final String TOKEN_USE_REFRESH = "refresh";

    private final KeyProvider keyService;
    private final long accessExpiryMs;
    private final long refreshExpiryMs;

    public JwtTokenService(KeyProvider keyService,
                           long accessExpiryMs,
                           long refreshExpiryMs) {
        this.keyService      = keyService;
        this.accessExpiryMs  = accessExpiryMs;
        this.refreshExpiryMs = refreshExpiryMs;
    }

    @Override
    public String generateAccessToken(String userId, String email,
                                      String role, List<String> permissions,
                                      Map<String, Object> extraClaims) {
        String kid = keyService.activeKidFor(SigningKey.Type.ACCESS);
        PrivateKey privateKey = keyService.privateKeyFor(kid);

        Map<String, Object> claims = new HashMap<>();
        claims.put("email",       email);
        claims.put("role",        role);
        claims.put("permissions", permissions);
        if (extraClaims != null) claims.putAll(extraClaims);
        // Set last so no caller-supplied claim can relabel an access token (see parseAndValidate)
        claims.put("token_use",   TOKEN_USE_ACCESS);

        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(kid).and()   // kid in header
                .claims(claims)
                .subject(userId)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusMillis(accessExpiryMs)))
                .signWith(privateKey)
                .compact();
    }

    @Override
    public String generateRefreshToken(String userId, String sessionId, Instant expiresAt, long tokenVersion) {
        String kid = keyService.activeKidFor(SigningKey.Type.REFRESH);
        PrivateKey privateKey = keyService.privateKeyFor(kid);

        return Jwts.builder()
                .header().keyId(kid).and()   // kid in header
                .claim("token_use", TOKEN_USE_REFRESH)
                .claim("tv", tokenVersion)   // rotation version — see RefreshTokenReuseDetector
                .subject(userId)
                .id(sessionId)
                .issuedAt(new Date())
                .expiration(Date.from(expiresAt))
                .signWith(privateKey)
                .compact();
    }

    @Override
    public Map<String, Object> validateAccessToken(String token) {
        return parseAndValidate(token, SigningKey.Type.ACCESS, TOKEN_USE_ACCESS);
    }

    @Override
    public Map<String, Object> validateRefreshToken(String token) {
        return parseAndValidate(token, SigningKey.Type.REFRESH, TOKEN_USE_REFRESH);
    }

    @Override
    public Instant extractRefreshExpiry(String token) {
        try {
            // Parse without verification to extract kid, then verify
            String kid = extractKidFromHeader(token);
            PublicKey key = keyService.publicKeyFor(kid);
            if (key == null) return null;
            Claims c = Jwts.parser().verifyWith(key).build()
                    .parseSignedClaims(token).getPayload();
            return c.getExpiration().toInstant();
        } catch (ExpiredJwtException e) {
            return e.getClaims().getExpiration().toInstant();
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public long getAccessExpiryMs()  { return accessExpiryMs; }

    @Override
    public long getRefreshExpiryMs() { return refreshExpiryMs; }

    // ── Private helpers ───────────────────────────────────────────────────────────

    private Map<String, Object> parseAndValidate(String token, String keyType, String tokenUse) {
        String kid = extractKidFromHeader(token);

        // Reject tokens whose kid belongs to a different key type — prevents a refresh
        // token from being accepted where an access token is required (type confusion).
        String actualKeyType = keyService.keyTypeFor(kid);
        if (actualKeyType != null && !keyType.equals(actualKeyType)) {
            throw new JwtException("Token key-type mismatch: expected=" + keyType
                    + " but kid=" + kid + " belongs to " + actualKeyType);
        }

        PublicKey publicKey;
        try {
            publicKey = keyService.publicKeyFor(kid);
        } catch (IllegalArgumentException e) {
            // A remote (JWKS) provider signals an unknown kid this way; it is a bad token, not a server error
            throw new JwtException("Unknown kid: " + kid, e);
        }
        if (publicKey == null) {
            throw new JwtException("Unknown kid: " + kid);
        }
        Map<String, Object> claims = new HashMap<>(
                Jwts.parser()
                        .verifyWith(publicKey)
                        .build()
                        .parseSignedClaims(token)
                        .getPayload()
        );
        // The key type alone is not enough: a verifier that sees every published key (the gateway reads the JWKS,
        // which carries the refresh keys too) cannot tell them apart, so a refresh token would pass as an access token.
        if (!tokenUse.equals(claims.get("token_use"))) {
            throw new JwtException("Token use is '" + claims.get("token_use") + "', expected '" + tokenUse + "'");
        }
        return claims;
    }

    private static final io.jsonwebtoken.io.Deserializer<Map<String, ?>> HEADER_JSON =
            new io.jsonwebtoken.jackson.io.JacksonDeserializer<>();

    /**
     * Extract kid from JWT header WITHOUT signature verification.
     * Safe — we only use it to look up the public key, which then verifies the signature.
     *
     * The header is decoded and parsed as JSON by the same deserializer jjwt uses, so spacing, escapes and key order in
     * the header cannot change what is read (a text search for {@code "kid":} did). Anything that is not a JSON object with
     * a non-blank string {@code kid} is a {@link JwtException}, never another exception type.
     */
    private String extractKidFromHeader(String token) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length < 2) throw new JwtException("Malformed JWT: fewer than 2 parts");

            Map<String, ?> header = HEADER_JSON.deserialize(io.jsonwebtoken.io.Decoders.BASE64URL.decode(parts[0]));
            Object kid = header == null ? null : header.get("kid");
            if (!(kid instanceof String id) || id.isBlank()) throw new JwtException("No 'kid' in JWT header");
            return id;
        } catch (JwtException e) {
            throw e;
        } catch (Exception e) {
            throw new JwtException("Cannot parse JWT header", e);
        }
    }
}
