"use client";

import { useSession, signIn, signOut } from "next-auth/react";
import { useState } from "react";
import {
  Box,
  Button,
  Card,
  Container,
  Flex,
  Heading,
  HStack,
  Image,
  Spinner,
  Stack,
  Text,
  VStack,
  Badge,
} from "@chakra-ui/react";
import {
  LuShieldCheck,
  LuLogIn,
  LuLogOut,
  LuKey,
  LuZap,
  LuCheck,
  LuCopy,
  LuUser,
  LuFingerprint,
} from "react-icons/lu";

export default function Dashboard() {
  const { data: session, status } = useSession();
  const [resourceResponse, setResourceResponse] = useState<string | null>(null);
  const [loadingResource, setLoadingResource] = useState(false);
  const [copiedAccess, setCopiedAccess] = useState(false);
  const [copiedId, setCopiedId] = useState(false);

  const copyToClipboard = (text: string, type: "access" | "id") => {
    navigator.clipboard.writeText(text);
    if (type === "access") {
      setCopiedAccess(true);
      setTimeout(() => setCopiedAccess(false), 2000);
    } else {
      setCopiedId(true);
      setTimeout(() => setCopiedId(false), 2000);
    }
  };

  const fetchProtectedData = async () => {
    if (!session?.accessToken) return;
    setLoadingResource(true);
    setResourceResponse(null);

    try {
      const res = await fetch("http://localhost:8081/api/v1/userinfo", {
        headers: {
          Authorization: `Bearer ${session.accessToken}`,
        },
      });

      const data = await res.json();
      setResourceResponse(JSON.stringify(data, null, 2));
    } catch (err: any) {
      setResourceResponse(`Error connecting to Resource Server: ${err.message}`);
    } finally {
      setLoadingResource(false);
    }
  };

  if (status === "loading") {
    return (
      <Flex minH="100vh" align="center" justify="center" bg="gray.950">
        <VStack gap={4}>
          <Spinner size="xl" color="cyan.400" />
          <Text color="gray.400" fontSize="sm">
            Initializing Authentication Session...
          </Text>
        </VStack>
      </Flex>
    );
  }

  return (
    <Flex
      minH="100vh"
      w="100%"
      bg="gray.950"
      color="gray.100"
      align="center"
      justify="center"
      py={{ base: 8, md: 16 }}
      px={4}
    >
      <Container maxW={session ? "4xl" : "lg"} mx="auto" px={0}>
        {/* Header */}
        <VStack gap={3} textAlign="center" mb={session ? 8 : 8} align="center">
          <HStack gap={3} justify="center" align="center">
            <Box p={2.5} bg="cyan.950" borderRadius="xl" border="1px solid" borderColor="cyan.800">
              <LuShieldCheck size={32} color="#38bdf8" />
            </Box>
            <Heading size="2xl" fontWeight="extrabold" letterSpacing="tight" color="cyan.400">
              GoAuth Client
            </Heading>
          </HStack>
          <Text color="gray.400" fontSize="sm" maxW="md" textAlign="center">
            Next.js App Router + Chakra UI v3 demonstrating OAuth 2.0 Authorization Code Flow with PKCE (RFC 7636).
          </Text>
        </VStack>

        {!session ? (
          /* Sign In Card - Centered with fixed max width */
          <Box maxW="md" mx="auto" w="100%">
            <Card.Root
              bg="gray.900"
              border="1px solid"
              borderColor="gray.800"
              borderRadius="2xl"
              p={{ base: 6, md: 8 }}
              textAlign="center"
              boxShadow="0 25px 50px -12px rgba(0, 0, 0, 0.7)"
            >
              <Card.Body>
                <VStack gap={6} py={2} align="center">
                  <Box
                    p={4}
                    borderRadius="full"
                    bg="cyan.950"
                    border="1px solid"
                    borderColor="cyan.800"
                  >
                    <LuFingerprint size={42} color="#38bdf8" />
                  </Box>

                  <VStack gap={1} textAlign="center" align="center">
                    <Heading size="lg" fontWeight="bold">
                      No Active Session
                    </Heading>
                    <Text color="gray.400" fontSize="sm" maxW="xs">
                      Authenticate against the Go OpenID Connect provider using PKCE challenge verification.
                    </Text>
                  </VStack>

                  <Button
                    size="lg"
                    w="100%"
                    bg="cyan.600"
                    color="white"
                    _hover={{ bg: "cyan.500" }}
                    py={6}
                    fontWeight="semibold"
                    borderRadius="xl"
                    onClick={() => signIn("custom-oidc")}
                  >
                    <HStack gap={2}>
                      <LuLogIn size={20} />
                      <Text>Sign in with Go Provider (PKCE)</Text>
                    </HStack>
                  </Button>
                </VStack>
              </Card.Body>
            </Card.Root>
          </Box>
        ) : (
          /* Authenticated Dashboard */
          <Stack gap={6}>
            {/* User Profile Card */}
            <Card.Root
              bg="gray.900"
              border="1px solid"
              borderColor="gray.800"
              borderRadius="2xl"
              p={6}
              boxShadow="0 10px 30px -10px rgba(0, 0, 0, 0.5)"
            >
              <Card.Body>
                <Flex
                  direction={{ base: "column", sm: "row" }}
                  align={{ base: "flex-start", sm: "center" }}
                  justify="space-between"
                  gap={4}
                >
                  <HStack gap={4}>
                    {session.user?.image ? (
                      <Image
                        src={session.user.image}
                        alt={session.user.name || "User Avatar"}
                        boxSize="60px"
                        borderRadius="full"
                        border="2px solid"
                        borderColor="cyan.400"
                      />
                    ) : (
                      <Box
                        boxSize="60px"
                        borderRadius="full"
                        bg="cyan.900"
                        display="flex"
                        alignItems="center"
                        justifyContent="center"
                        border="2px solid"
                        borderColor="cyan.500"
                      >
                        <LuUser size={28} color="#38bdf8" />
                      </Box>
                    )}

                    <VStack align="flex-start" gap={1}>
                      <HStack gap={2}>
                        <Heading size="md" fontWeight="bold">
                          {session.user?.name || "Authenticated User"}
                        </Heading>
                        <Badge colorPalette="green" size="sm" variant="subtle">
                          ✓ Verified OIDC
                        </Badge>
                      </HStack>
                      <Text color="gray.400" fontSize="sm">
                        {session.user?.email}
                      </Text>
                    </VStack>
                  </HStack>

                  <Button
                    variant="outline"
                    colorPalette="red"
                    size="sm"
                    borderRadius="lg"
                    onClick={() => signOut()}
                  >
                    <HStack gap={2}>
                      <LuLogOut size={16} />
                      <Text>Sign Out</Text>
                    </HStack>
                  </Button>
                </Flex>
              </Card.Body>
            </Card.Root>

            {/* Tokens Section */}
            <Card.Root
              bg="gray.900"
              border="1px solid"
              borderColor="gray.800"
              borderRadius="2xl"
              p={6}
            >
              <Card.Header pb={4}>
                <HStack gap={2}>
                  <LuKey size={20} color="#38bdf8" />
                  <Heading size="md">OIDC & OAuth 2.0 Tokens</Heading>
                </HStack>
              </Card.Header>

              <Card.Body>
                <Stack gap={5}>
                  {/* Access Token */}
                  <Box>
                    <Flex justify="space-between" align="center" mb={2}>
                      <Text fontSize="xs" fontWeight="semibold" textTransform="uppercase" color="gray.400">
                        Access Token (RS256 JWT)
                      </Text>
                      <Button
                        size="xs"
                        variant="ghost"
                        colorPalette="cyan"
                        onClick={() => copyToClipboard(session.accessToken || "", "access")}
                      >
                        <HStack gap={1}>
                          {copiedAccess ? <LuCheck size={14} /> : <LuCopy size={14} />}
                          <Text>{copiedAccess ? "Copied!" : "Copy"}</Text>
                        </HStack>
                      </Button>
                    </Flex>
                    <Box
                      p={3}
                      bg="gray.950"
                      border="1px solid"
                      borderColor="gray.800"
                      borderRadius="lg"
                      fontFamily="mono"
                      fontSize="xs"
                      color="cyan.300"
                      overflowX="auto"
                      whiteSpace="pre-wrap"
                      wordBreak="break-all"
                      maxH="100px"
                      overflowY="auto"
                    >
                      {session.accessToken || "No access token found"}
                    </Box>
                  </Box>

                  {/* ID Token */}
                  {session.idToken && (
                    <Box>
                      <Flex justify="space-between" align="center" mb={2}>
                        <Text fontSize="xs" fontWeight="semibold" textTransform="uppercase" color="gray.400">
                          ID Token (OpenID Claims)
                        </Text>
                        <Button
                          size="xs"
                          variant="ghost"
                          colorPalette="cyan"
                          onClick={() => copyToClipboard(session.idToken || "", "id")}
                        >
                          <HStack gap={1}>
                            {copiedId ? <LuCheck size={14} /> : <LuCopy size={14} />}
                            <Text>{copiedId ? "Copied!" : "Copy"}</Text>
                          </HStack>
                        </Button>
                      </Flex>
                      <Box
                        p={3}
                        bg="gray.950"
                        border="1px solid"
                        borderColor="gray.800"
                        borderRadius="lg"
                        fontFamily="mono"
                        fontSize="xs"
                        color="purple.300"
                        overflowX="auto"
                        whiteSpace="pre-wrap"
                        wordBreak="break-all"
                        maxH="100px"
                        overflowY="auto"
                      >
                        {session.idToken}
                      </Box>
                    </Box>
                  )}
                </Stack>
              </Card.Body>
            </Card.Root>

            {/* Resource Server API Test */}
            <Card.Root
              bg="gray.900"
              border="1px solid"
              borderColor="gray.800"
              borderRadius="2xl"
              p={6}
            >
              <Card.Header pb={2}>
                <HStack gap={2}>
                  <LuZap size={20} color="#fbbf24" />
                  <Heading size="md">Test Protected Resource Server</Heading>
                </HStack>
              </Card.Header>

              <Card.Body>
                <Stack gap={4}>
                  <Text color="gray.400" fontSize="sm">
                    Makes an authenticated <code>GET /api/v1/userinfo</code> request to the Go Resource Server at <code>http://localhost:8081</code> with the Bearer Access Token.
                  </Text>

                  <Button
                    colorPalette="teal"
                    size="md"
                    borderRadius="lg"
                    fontWeight="semibold"
                    onClick={fetchProtectedData}
                    disabled={loadingResource}
                  >
                    <HStack gap={2}>
                      <LuZap size={16} />
                      <Text>{loadingResource ? "Validating Bearer Token..." : "⚡ Call Protected Resource API"}</Text>
                    </HStack>
                  </Button>

                  {resourceResponse && (
                    <Box mt={2}>
                      <Text fontSize="xs" fontWeight="semibold" textTransform="uppercase" color="gray.400" mb={2}>
                        Resource Server Response (Status 200 OK):
                      </Text>
                      <Box
                        p={4}
                        bg="gray.950"
                        border="1px solid"
                        borderColor="teal.800"
                        borderRadius="lg"
                        fontFamily="mono"
                        fontSize="xs"
                        color="teal.300"
                        whiteSpace="pre"
                        overflowX="auto"
                      >
                        {resourceResponse}
                      </Box>
                    </Box>
                  )}
                </Stack>
              </Card.Body>
            </Card.Root>
          </Stack>
        )}
      </Container>
    </Flex>
  );
}
