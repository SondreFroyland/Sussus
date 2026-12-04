# escape=`
# Classic ELMAH 1.2.2 and Elmah.MVC 2.1.2 on IIS 10 and .NET Framework 4.8 (Windows
# Server Core ltsc2022, process isolation). Built and run only by the workflow
# .github/workflows/verify-windows.yml on a windows-2022 runner; not part of the
# Linux lab. ELMAH_MODE (entrypoint.ps1) picks config\web.<mode>.config at run time:
# classic-open, classic-denied, classic-ramm, mvc-open, mvc-default.
#
# The base is pinned to the digest the windows-2022 runner image caches
# (images/windows/Windows2022-Readme.md, "Cached Docker images"; image 20261123):
# 4.8-windowsservercore-ltsc2022, which MCR has not updated since its
# 4.8-20250909 tag, so the build pulls nothing.
# pkg\ is filled by `winlab.py packages` (NuGet packages from api.nuget.org, pinned
# by sha256): pkg\bin-classic holds Elmah.dll, pkg\bin-mvc the MVC 4 assemblies and
# Elmah.Mvc.dll. No error is planted at build time: winlab.py plants them through
# local requests (curl.exe to localhost inside the container) after the start.
FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8-windowsservercore-ltsc2022@sha256:ec04e733695f49a0dc9132184f6b06704866b34f422004093c1972512c86259e

SHELL ["powershell", "-NoProfile", "-Command", "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue';"]

# The W3C access log is what winlab.py checks the scanner's requests against. The
# base enables IIS-WebServerRole with DISM (image history); make sure HTTP logging is
# part of it (3010: done, restart pending, which a container never needs).
RUN dism /Online /Quiet /NoRestart /Enable-Feature /All /FeatureName:IIS-HttpLogging; `
    if ($LASTEXITCODE -notin 0, 3010) { throw "dism exited $LASTEXITCODE" }

COPY site/ C:/inetpub/wwwroot/
COPY pkg/bin-classic/ C:/inetpub/wwwroot/bin/
COPY pkg/bin-mvc/ C:/lab/bin-mvc/
COPY config/ C:/lab/config/
COPY entrypoint.ps1 C:/lab/

# XmlFileErrorLog writes one file per error into App_Data; the application pool
# identity (a member of IIS_IUSRS at run time) needs to modify it.
RUN New-Item -ItemType Directory -Force C:\inetpub\wwwroot\App_Data | Out-Null; `
    icacls C:\inetpub\wwwroot\App_Data /grant 'IIS_IUSRS:(OI)(CI)M' | Out-Null; `
    if ($LASTEXITCODE) { throw 'icacls failed' }

ENV ELMAH_MODE=classic-open
EXPOSE 80
ENTRYPOINT ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:\\lab\\entrypoint.ps1"]
