# Compila RegistroScanner.exe senza Visual Studio, con le stesse opzioni di RegistroScanner/build.cmd:
#   docker build --output . .
# L'exe si apre solo su Windows: qui si compila e basta.
FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine AS compila
WORKDIR /p
RUN wget -qO ref.zip https://www.nuget.org/api/v2/package/Microsoft.NETFramework.ReferenceAssemblies.net472/1.0.3 && unzip -q ref.zip 'build/*' -d ref
COPY RegistroScanner/ .
RUN REF=ref/build/.NETFramework/v4.7.2 && dotnet /usr/share/dotnet/sdk/*/Roslyn/bincore/csc.dll /nologo /noconfig /nostdlib+ /target:winexe /platform:x64 /optimize+ /warn:4 /codepage:65001 /utf8output \
  /win32manifest:app.manifest /out:RegistroScanner.exe \
  /r:$REF/mscorlib.dll /r:$REF/System.dll /r:$REF/System.Core.dll /r:$REF/System.Windows.Forms.dll /r:$REF/System.Drawing.dll /r:$REF/Microsoft.CSharp.dll src/*.cs

FROM scratch
COPY --from=compila /p/RegistroScanner.exe /
