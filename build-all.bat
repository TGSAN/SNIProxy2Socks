:: Linux musl
dotnet publish SNIProxy2Socks.csproj -c Release -r linux-musl-x64
dotnet publish SNIProxy2Socks.csproj -c Release -r linux-musl-arm64

:: Linux glibc
dotnet publish SNIProxy2Socks.csproj -c Release -r linux-x64
dotnet publish SNIProxy2Socks.csproj -c Release -r linux-arm64

:: macOS / Windows
dotnet publish SNIProxy2Socks.csproj -c Release -r osx-arm64
dotnet publish SNIProxy2Socks.csproj -c Release -r osx-x64
dotnet publish SNIProxy2Socks.csproj -c Release -r win-x64