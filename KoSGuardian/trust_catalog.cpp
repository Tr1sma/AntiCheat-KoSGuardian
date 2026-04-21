#include "framework.h"
#include "trust_catalog.h"
#include <bcrypt.h>
#include <wincrypt.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace TrustCatalog
{
    namespace
    {
        constexpr wchar_t kCatalogFileName[] = L"runtime-catalog.txt";
        constexpr wchar_t kSignatureFileName[] = L"runtime-catalog.sig";

        struct FileEntry
        {
            std::wstring Kind;
            std::wstring Sha256;
        };

        std::wstring g_BaseDirectory;
        std::wstring g_SigningProfile;
        std::map<std::wstring, FileEntry, std::less<>> g_Files;
        bool g_Loaded = false;

        const char kReleaseManifestPublicKeyPem[] =
            "-----BEGIN PUBLIC KEY-----\n"
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwqKzMVYKl7zztgZGl6f1\n"
            "b71puGqBGGwJwLsF+Roow3V4bbWJigJPv3Ws/RwmBklbFUn0+LcOCm3LZRzzvOt5\n"
            "ImPToZtgaqab+uxUYKQFaYBft2qPw9pctCbnn0vIEN8fv2a9cxmy91Q3mgU5ZkrS\n"
            "xkNDCjzbwskeewnXRu2ADcz7E2XpncNBuYAQuUeQMEbP6xuD2NUg8zqgIEkuK1fo\n"
            "RTH76SPygPQDmr7FhTvOihlbE6hf/n5ddjf9yZ1hOSs9QhmL6SiuaQ6QudlCEMUK\n"
            "kXDcxcAggyz3hCAwyufUbdYOb4+qBYwhXdK5pdY7eWpnDC4JeC35lsWcxB3U7i1U\n"
            "TQIDAQAB\n"
            "-----END PUBLIC KEY-----\n";

#if defined(LOCAL_RELEASE_SIGNING)
        const char kLocalReleaseManifestPublicKeyPem[] =
            "-----BEGIN PUBLIC KEY-----\n"
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvBNW+0EFMgSXZjdpRpy7\n"
            "pYfMIsCdNKfo5zRAxauoUZjuu+2QfS39pQUNE1z056Q58Om8vVIsavJLFrdVq5Fx\n"
            "Kn2ZjrZErXYsxaxbt0wK4TIgoCewZ0gaPqkNd1ghSFVEAyEJyYUdzcRJls1MLq50\n"
            "I1kpIqw+bviZm1CjWEUkHzpcUDjpJcepFPUzaZBsFjrG239Wt3q0K7FBrMn494GR\n"
            "DQ8JqxHejPXy9mhOiYxpWa9qIlzd/vQB4Q+UplLWslvpqBP2qEjbjsVEaBrSfgJ8\n"
            "nbMfoe+PGcMVlrDSTN52JfWmFBLkvy8dWfWStsC1znySisfL+DJxwM2D1k6FwrOg\n"
            "pQIDAQAB\n"
            "-----END PUBLIC KEY-----\n";
#endif

#if defined(_DEBUG)
        const char kDevelopmentManifestPublicKeyPem[] =
            "-----BEGIN PUBLIC KEY-----\n"
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1PM3b1N8JIfbl7eNUMGx\n"
            "Ps08jm7z7NoIIyJNJr4feJNqz0kf89yi4BMcaObdTo9zrOCyMuOCwDW75eclnh8W\n"
            "XqIg9/Vj63/TSqBWK2PY8xwsim0+Bjytd+6953zNKWqmh3iTb+FfSyzcU6V3Gy8y\n"
            "rV6dC2DhSXmYJb7HdUCd59R04nA7t8n+cVv9ZI8je9IOsgEEabyoBao9Z6PUa2Ap\n"
            "LiWRvTAavazyRdQdhVFPWqHh3dxecwicrEI0HK2lHkcgDDD89YoKMTjkXf44IrsR\n"
            "W4uvIN8J3SuV5/uiJkujc54mPloyxE+zAWXOMOopgjk0B1uzyn6jIknk2+6Rzmq7\n"
            "9QIDAQAB\n"
            "-----END PUBLIC KEY-----\n";
#endif

        std::wstring ToLower(std::wstring value)
        {
            std::transform(value.begin(), value.end(), value.begin(), ::towlower);
            return value;
        }

        std::wstring GetCurrentBaseDirectory()
        {
            wchar_t currentExe[MAX_PATH] = {};
            GetModuleFileNameW(nullptr, currentExe, MAX_PATH);

            std::wstring path = ToLower(currentExe);
            size_t slash = path.find_last_of(L'\\');
            if (slash != std::wstring::npos)
                path.resize(slash + 1);

            return path;
        }

        std::wstring NormalizeAbsolutePath(const std::wstring& rawPath)
        {
            wchar_t buffer[MAX_PATH] = {};
            if (!GetFullPathNameW(rawPath.c_str(), MAX_PATH, buffer, nullptr))
                return ToLower(rawPath);

            return ToLower(buffer);
        }

        std::wstring NormalizeRelativePath(std::wstring relativePath)
        {
            std::replace(relativePath.begin(), relativePath.end(), L'/', L'\\');
            return ToLower(relativePath);
        }

        bool ReadFileBytes(const std::wstring& path, std::vector<unsigned char>& outBytes)
        {
            HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file == INVALID_HANDLE_VALUE)
                return false;

            LARGE_INTEGER size = {};
            if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > 4 * 1024 * 1024)
            {
                CloseHandle(file);
                return false;
            }

            outBytes.resize(static_cast<size_t>(size.QuadPart));
            DWORD bytesRead = 0;
            bool ok = outBytes.empty() || ReadFile(file, outBytes.data(), static_cast<DWORD>(outBytes.size()), &bytesRead, nullptr);
            CloseHandle(file);
            if (!ok)
                return false;

            outBytes.resize(bytesRead);
            return true;
        }

        bool ComputeSha256Hex(const std::wstring& path, std::wstring& outHex)
        {
            HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file == INVALID_HANDLE_VALUE)
                return false;

            BCRYPT_ALG_HANDLE algorithm = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            DWORD objectLength = 0;
            DWORD hashLength = 0;
            DWORD cbResult = 0;
            std::vector<UCHAR> hashObject;
            std::vector<UCHAR> hashBytes;
            BYTE buffer[4096];
            DWORD bytesRead = 0;
            bool success = false;

            do
            {
                if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
                    break;

                if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &cbResult, 0) != 0)
                    break;

                if (BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &cbResult, 0) != 0)
                    break;

                hashObject.resize(objectLength);
                hashBytes.resize(hashLength);

                if (BCryptCreateHash(algorithm, &hash, hashObject.data(), static_cast<ULONG>(hashObject.size()), nullptr, 0, 0) != 0)
                    break;

                for (;;)
                {
                    if (!ReadFile(file, buffer, sizeof(buffer), &bytesRead, nullptr))
                        break;

                    if (bytesRead == 0)
                    {
                        success = true;
                        break;
                    }

                    if (BCryptHashData(hash, buffer, bytesRead, 0) != 0)
                    {
                        success = false;
                        break;
                    }
                }

                if (!success)
                    break;

                if (BCryptFinishHash(hash, hashBytes.data(), static_cast<ULONG>(hashBytes.size()), 0) != 0)
                {
                    success = false;
                    break;
                }

                static constexpr wchar_t hexDigits[] = L"0123456789ABCDEF";
                outHex.clear();
                outHex.reserve(hashBytes.size() * 2);
                for (UCHAR byte : hashBytes)
                {
                    outHex.push_back(hexDigits[(byte >> 4) & 0x0F]);
                    outHex.push_back(hexDigits[byte & 0x0F]);
                }

                success = true;
            }
            while (false);

            if (hash)
                BCryptDestroyHash(hash);
            if (algorithm)
                BCryptCloseAlgorithmProvider(algorithm, 0);
            CloseHandle(file);
            return success;
        }

        bool ComputeSha256(const std::vector<unsigned char>& bytes, std::vector<unsigned char>& outHash)
        {
            BCRYPT_ALG_HANDLE algorithm = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            DWORD objectLength = 0;
            DWORD hashLength = 0;
            DWORD cbResult = 0;
            std::vector<UCHAR> hashObject;
            bool success = false;

            do
            {
                if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
                    break;

                if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &cbResult, 0) != 0)
                    break;

                if (BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &cbResult, 0) != 0)
                    break;

                hashObject.resize(objectLength);
                outHash.resize(hashLength);

                if (BCryptCreateHash(algorithm, &hash, hashObject.data(), static_cast<ULONG>(hashObject.size()), nullptr, 0, 0) != 0)
                    break;

                if (!bytes.empty() && BCryptHashData(hash, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()), 0) != 0)
                    break;

                if (BCryptFinishHash(hash, outHash.data(), static_cast<ULONG>(outHash.size()), 0) != 0)
                    break;

                success = true;
            }
            while (false);

            if (hash)
                BCryptDestroyHash(hash);
            if (algorithm)
                BCryptCloseAlgorithmProvider(algorithm, 0);
            return success;
        }

        bool DecodeBase64(const std::string& text, std::vector<unsigned char>& outBytes)
        {
            DWORD needed = 0;
            if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64_ANY, nullptr, &needed, nullptr, nullptr))
                return false;

            outBytes.resize(needed);
            return CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64_ANY, outBytes.data(), &needed, nullptr, nullptr) == TRUE;
        }

        const char* GetPublicKeyPem(const std::wstring& signingProfile)
        {
            if (signingProfile == L"release")
                return kReleaseManifestPublicKeyPem;

#if defined(LOCAL_RELEASE_SIGNING)
            if (signingProfile == L"local-release")
                return kLocalReleaseManifestPublicKeyPem;
#endif

#if defined(_DEBUG)
            if (signingProfile == L"dev")
                return kDevelopmentManifestPublicKeyPem;
#endif

            return nullptr;
        }

        bool VerifySignature(const std::vector<unsigned char>& payloadBytes, const std::vector<unsigned char>& signatureBytes, const std::wstring& signingProfile)
        {
            const char* publicKeyPem = GetPublicKeyPem(signingProfile);
            if (!publicKeyPem)
                return false;

            std::vector<unsigned char> publicKeyBytes;
            if (!DecodeBase64(publicKeyPem, publicKeyBytes))
                return false;

            DWORD infoSize = 0;
            if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, publicKeyBytes.data(), static_cast<DWORD>(publicKeyBytes.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, nullptr, &infoSize))
                return false;

            CERT_PUBLIC_KEY_INFO* publicKeyInfo = nullptr;
            if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, publicKeyBytes.data(), static_cast<DWORD>(publicKeyBytes.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &publicKeyInfo, &infoSize))
                return false;

            BCRYPT_KEY_HANDLE keyHandle = nullptr;
            bool success = false;
            do
            {
                if (!publicKeyInfo)
                    break;

                if (CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, publicKeyInfo, 0, nullptr, &keyHandle) != ERROR_SUCCESS)
                    break;

                std::vector<unsigned char> payloadHash;
                if (!ComputeSha256(payloadBytes, payloadHash))
                    break;

                BCRYPT_PKCS1_PADDING_INFO paddingInfo = {};
                paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;

                success = BCryptVerifySignature(keyHandle, &paddingInfo, payloadHash.data(), static_cast<ULONG>(payloadHash.size()), const_cast<PUCHAR>(signatureBytes.data()), static_cast<ULONG>(signatureBytes.size()), BCRYPT_PAD_PKCS1) == 0;
            }
            while (false);

            if (keyHandle)
                BCryptDestroyKey(keyHandle);
            if (publicKeyInfo)
                LocalFree(publicKeyInfo);
            return success;
        }

        bool ParseCatalog(const std::vector<unsigned char>& payloadBytes, std::wstring& outProfile, std::map<std::wstring, FileEntry, std::less<>>& outFiles)
        {
            std::string payload(reinterpret_cast<const char*>(payloadBytes.data()), payloadBytes.size());
            std::istringstream stream(payload);
            std::string line;
            int format = 0;
            bool sawProfile = false;

            while (std::getline(stream, line))
            {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();

                if (line.empty())
                    continue;

                if (line.rfind("format=", 0) == 0)
                {
                    format = atoi(line.substr(7).c_str());
                    continue;
                }

                if (line.rfind("signing-profile=", 0) == 0)
                {
                    outProfile.assign(line.begin() + 16, line.end());
                    outProfile = ToLower(outProfile);
                    sawProfile = !outProfile.empty();
                    continue;
                }

                if (line.rfind("build-id=", 0) == 0)
                    continue;

                if (line.rfind("file|", 0) != 0)
                    return false;

                size_t first = line.find('|', 5);
                size_t second = first == std::string::npos ? std::string::npos : line.find('|', first + 1);
                if (first == std::string::npos || second == std::string::npos)
                    return false;

                std::string relativePath = line.substr(5, first - 5);
                std::string kind = line.substr(first + 1, second - first - 1);
                std::string sha256 = line.substr(second + 1);
                if (relativePath.empty() || kind.empty() || sha256.size() != 64)
                    return false;

                std::wstring relativeWide(relativePath.begin(), relativePath.end());
                std::wstring kindWide(kind.begin(), kind.end());
                std::wstring shaWide(sha256.begin(), sha256.end());
                outFiles[NormalizeRelativePath(relativeWide)] = { ToLower(kindWide), ToLower(shaWide) };
            }

            return format == 1 && sawProfile;
        }
    }

    void Reset()
    {
        g_BaseDirectory.clear();
        g_SigningProfile.clear();
        g_Files.clear();
        g_Loaded = false;
    }

    bool LoadCurrentDirectory()
    {
        Reset();
        g_BaseDirectory = GetCurrentBaseDirectory();

        std::vector<unsigned char> payloadBytes;
        std::vector<unsigned char> signatureBytes;
        if (!ReadFileBytes(g_BaseDirectory + kCatalogFileName, payloadBytes) ||
            !ReadFileBytes(g_BaseDirectory + kSignatureFileName, signatureBytes))
        {
            Reset();
            return false;
        }

        std::string signatureText(reinterpret_cast<const char*>(signatureBytes.data()), signatureBytes.size());
        if (!DecodeBase64(signatureText, signatureBytes))
        {
            Reset();
            return false;
        }

        if (!ParseCatalog(payloadBytes, g_SigningProfile, g_Files) ||
            !VerifySignature(payloadBytes, signatureBytes, g_SigningProfile))
        {
            Reset();
            return false;
        }

        g_Loaded = true;
        return true;
    }

    bool IsLoaded()
    {
        return g_Loaded;
    }

    bool IsRelaxedProfile()
    {
        return g_Loaded && (g_SigningProfile == L"local-release" || g_SigningProfile == L"dev");
    }

    const std::wstring& GetBaseDirectory()
    {
        if (g_BaseDirectory.empty())
            g_BaseDirectory = GetCurrentBaseDirectory();

        return g_BaseDirectory;
    }

    bool IsPathInsideBaseDirectory(const std::wstring& absolutePath)
    {
        std::wstring normalized = NormalizeAbsolutePath(absolutePath);
        const std::wstring& baseDirectory = GetBaseDirectory();
        return normalized.size() > baseDirectory.size() && normalized.compare(0, baseDirectory.size(), baseDirectory) == 0;
    }

    bool ValidateExpectedFile(const wchar_t* relativePath)
    {
        if (!relativePath || !g_Loaded)
            return false;

        std::wstring normalizedRelative = NormalizeRelativePath(relativePath);
        return ValidateAbsolutePath(GetBaseDirectory() + normalizedRelative);
    }

    bool ValidateAbsolutePath(const std::wstring& absolutePath)
    {
        if (!g_Loaded)
            return false;

        std::wstring normalizedAbsolute = NormalizeAbsolutePath(absolutePath);
        const std::wstring& baseDirectory = GetBaseDirectory();
        if (normalizedAbsolute.size() <= baseDirectory.size() || normalizedAbsolute.compare(0, baseDirectory.size(), baseDirectory) != 0)
            return false;

        std::wstring relativePath = normalizedAbsolute.substr(baseDirectory.size());
        auto match = g_Files.find(relativePath);
        if (match == g_Files.end())
            return false;

        std::wstring actualHash;
        if (!ComputeSha256Hex(normalizedAbsolute, actualHash))
            return false;

        return ToLower(actualHash) == match->second.Sha256;
    }
}
