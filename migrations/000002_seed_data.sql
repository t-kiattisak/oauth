-- Seed User (Password: "password123")
INSERT INTO users (id, email, password_hash, name, picture, email_verified)
VALUES (
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    'developer@example.com',
    '$2a$10$O9nIBa2nwo4U8ydU1udwF.x0zUxXV0bJMABT9hD6nv8d779CZ4QnG',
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
    '$2a$10$Gu5//4qxGWrd1gCo8zOv0OaunwprTELYHQQl9ro71aRu/SWYQds3m',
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
