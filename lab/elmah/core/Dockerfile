# ElmahCore on ASP.NET Core 8 (Kestrel, port 8080). ElmahCore comes from nuget.org,
# version pinned in app.csproj (2.1.2, the last release; ELMAHCORE_VERSION=1.2.7
# builds the 1.x list page, which the lab does not run).
# SDK and RUNTIME only exist so a sandbox behind a TLS-inspecting proxy can swap in
# images that trust its CA; the lab uses the defaults.
ARG SDK=mcr.microsoft.com/dotnet/sdk:8.0.428
ARG RUNTIME=mcr.microsoft.com/dotnet/aspnet:8.0.34
FROM ${SDK} AS build
ARG ELMAHCORE_VERSION=2.1.2
WORKDIR /src
COPY app.csproj ./
RUN dotnet restore -p:ElmahCoreVersion=${ELMAHCORE_VERSION}
COPY Program.cs ./
RUN dotnet publish -c Release -o /out --no-restore -p:ElmahCoreVersion=${ELMAHCORE_VERSION}

FROM ${RUNTIME}
WORKDIR /app
COPY --from=build /out .
COPY state.sh healthcheck.sh /lab/
RUN mkdir /var/lib/elmah && chown app /var/lib/elmah
USER app
ENV ELMAH_MODE=open
EXPOSE 8080
ENTRYPOINT ["dotnet", "app.dll"]
