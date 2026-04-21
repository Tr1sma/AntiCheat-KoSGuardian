namespace CodeIntegrity
{
	bool InitializeTextHash(HMODULE hModule);
	bool IsCodePatched();
	bool InitializeExeHash();
	bool IsExePatched();
    int GetLastDllIntegrityIssue();
}
