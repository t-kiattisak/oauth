-- Seed User (Password: "password123")
-- bcrypt of "password123": $2a$10$wE9wzGq07aUa/H2gYhG8vuxuWz5UeH6n4YgN1kX8gU9vR0m3eOaGq (cost 10)
-- หรือ $2a$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy
INSERT INTO users (id, email, password_hash, name, picture, email_verified)
VALUES (
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    'developer@example.com',
    '$2a$10$bB45V1Vb826Qz0lQhK0Qje0R2Vp8O1K5H7qWw4JzU.M2P6r.pZ1Y2',
    'John Developer',
    'https://avatars.githubusercontent.com/u/9919?v=4',
    true
) ON CONFLICT (email) DO UPDATE SET
    password_hash = EXCLUDED.password_hash,
    name = EXCLUDED.name,
    picture = EXCLUDED.picture;

-- Seed OAuth Client for Next.js App
-- client_id: "nextjs-client"
-- client_secret: "super-secret-client-key"
-- bcrypt hash of "super-secret-client-key": $2a$10$wKkS1vKj9mK0B1xY5gE8Vu5J7x0L1H4vM9kZ2sE5P3gW8uK9rT0v6
INSERT INTO oauth_clients (
    client_id,
    client_secret_hash,
    client_name,
    redirect_uris,
    allowed_grant_types,
    allowed_scopes,
    is_public
) VALUES (
    'nextjs-client',
    '$2a$10$wKkS1vKj9mK0B1xY5gE8Vu5J7x0L1H4vM9kZ2sE5P3gW8uK9rT0v6',
    'Next.js Client Application',
    ARRAY[
        'http://localhost:3000/api/auth/callback/custom-oidc',
        'http://127.0.0.1:3000/api/auth/callback/custom-oidc'
    ],
    ARRAY['authorization_code', 'refresh_token'],
    ARRAY['openid', 'profile', 'email', 'offline_access'],
    false
) ON CONFLICT (client_id) DO UPDATE SET
    client_secret_hash = EXCLUDED.client_secret_hash,
    redirect_uris = EXCLUDED.redirect_uris,
    allowed_grant_types = EXCLUDED.allowed_grant_types,
    allowed_scopes = EXCLUDED.allowed_scopes;
