FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY ["SecureTransformApi/SecureTransformApi.csproj", "SecureTransformApi/"]
RUN dotnet restore "SecureTransformApi/SecureTransformApi.csproj"
COPY . .
WORKDIR "/src/SecureTransformApi"
RUN dotnet publish "SecureTransformApi.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080
COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "SecureTransformApi.dll"]
