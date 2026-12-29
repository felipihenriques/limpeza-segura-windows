# Limpeza Segura para Windows 11

Aplicativo nativo para Windows 11 em português para **análise, limpeza segura de arquivos temporários/caches recriáveis, diagnóstico de discos (SSD/HD) e verificação de ameaças integrada ao Microsoft Defender**.

Compilado em **C++20 + Win32 API nativa (Common Controls v6)** com vinculação estática das bibliotecas de runtime (`-static`), gerando um único executável independente (`dist\LimpezaSegura.exe`) que não exige instalação prévia de .NET, Python, Java ou outras ferramentas.

- **Sem publicidade**
- **Sem telemetria ou conexões de rede**
- **Sem downloads ocultos**
- **Sem código ofuscado**
- **Sem limpeza automática silenciosa** (sempre inicia em modo de análise)

---

## Categorias suportadas

1. **Arquivos temporários do usuário** (`%TEMP%` / `%LOCALAPPDATA%\Temp`)
   - Preserva arquivos em uso e arquivos modificados nas últimas 24 horas.
2. **Arquivos temporários do Windows** (`C:\Windows\Temp`)
   - Itens protegidos podem exigir elevação administrativa (solicitada somente quando você escolher, com explicação clara).
3. **Caches recriáveis de navegadores** (Edge, Chrome, Brave, Vivaldi, Opera/Opera GX e Firefox `cache2`)
   - Remove **somente** pastas de cache recriável (`Cache\Cache_Data`, `Code Cache`, `GPUCache`, `GrShaderCache`, `ShaderCache`, `cache2\entries`).
   - **Nunca remove** senhas, favoritos, cookies, histórico, extensões ou sessões.
   - Exibe aviso de que páginas podem carregar mais devagar no primeiro uso.
   - **Nunca encerra navegadores à força** — arquivos em uso são ignorados e registrados.
4. **Caches de shaders gráficos recriáveis** (`D3DSCache`, `NVIDIA\DXCache`/`GLCache`, `AMD\DxCache`/`GLCache`, `Intel\ShaderCache`)
   - Desmarcado por padrão; recriado automaticamente por jogos e aplicativos gráficos.
5. **Miniaturas e caches temporários do Windows** (`thumbcache_*.db`, `iconcache_*.db` em `Explorer` e `INetCache\IE`)
   - Na pasta `Explorer`, somente arquivos `thumbcache_*.db` e `iconcache_*.db` são permitidos.
6. **Lixeira do Windows**
   - Desmarcada por padrão e exige **confirmação explícita separada** antes de esvaziar permanentemente.
7. **Downloads (opcional e individual)**
   - **Preservada por padrão.** Somente arquivos individuais selecionados manualmente pelo usuário no botão *"Revisar Downloads (opcional)..."* podem ser incluídos (e são movidos para a Lixeira).

---

## O que o programa NUNCA faz ou remove

- **Documentos, Fotos, Vídeos, Músicas, Área de Trabalho, OneDrive, Google Drive, Dropbox, iCloud, projetos (`.git`), jogos salvos (`Saved Games`) e máquinas virtuais (`VirtualBox VMs`, `VMware`, `Hyper-V`)** são bloqueados em código pelo `PathGuard`.
- **Nunca faz exclusão recursiva ampla** em `C:\`, `D:\`, `C:\Users`, `%USERPROFILE%`, `AppData` ou `C:\Windows`.
- **Nunca limpa o Registro do Windows**, nem remove drivers, atualizações (`SoftwareDistribution`), `WinSxS`, pontos de restauração, `Boot`/`EFI`/`Recovery` ou componentes do sistema.
- **Nunca encerra programas à força** nem altera serviços ou planos de energia.
- **Nunca segue links simbólicos ou junctions NTFS** (`FILE_ATTRIBUTE_REPARSE_POINT`) nem arquivos de nuvem/placeholder.
- **Nunca apaga evidências ou logs do Microsoft Defender**; se houver indícios de ransomware, roubo de credenciais ou comprometimento ativo, **interrompe a limpeza automática** e orienta desconectar da rede.

---

## Integração oficial com o Microsoft Defender

- Usa exclusivamente interfaces oficiais do Windows:
  - WMI `ROOT\Microsoft\Windows\Defender` (`MSFT_MpComputerStatus`, `MSFT_MpThreat`, `MSFT_MpThreat::Remove`)
  - Executável oficial `MpCmdRun.exe` instalado pelo próprio Windows
  - Interface oficial de Histórico de Proteção (`windowsdefender://threat`)
- Permite **Verificação rápida** e **Verificação completa**, com cancelamento, horário e resultado.
- Exibe avisos claros se o Defender estiver desativado, desatualizado ou indisponível.
- Nunca declara que o computador está livre de vírus com base apenas em uma verificação rápida ou incompleta.

---

## Como compilar a partir do código-fonte

### Pré-requisitos de compilação
- Windows 10/11 (x64)
- MinGW-W64 (`g++` com suporte a C++20 e `windres`)
- `cmake` (>= 3.25) e `ninja`

### Comandos (PowerShell)

```powershell
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build
```

Isso gera:
- Executável final independente: `dist\LimpezaSegura.exe`
- Suíte de testes de segurança: `build\LimpezaSeguraTests.exe`

### Executar os testes automatizados

```powershell
.\build\LimpezaSeguraTests.exe
```

Todos os testes rodam exclusivamente dentro de uma pasta sintética isolada (`build\test_sandbox_isolated`) e **nunca tocam em arquivos reais do usuário**.

---

## Como verificar a origem e integridade do executável

1. **Conferir o hash SHA-256** comparado ao arquivo `dist\SHA256SUMS.txt` gerado no build:
   ```powershell
   Get-FileHash .\dist\LimpezaSegura.exe -Algorithm SHA256
   ```
2. **Recompilar a partir do código-fonte auditável**:
   - Todo o código está em `include\`, `src\` e `resources\` sem binários ocultos nem dependências de terceiros baixadas da internet.
3. **Inspecionar DLLs importadas** (confirmar que usa apenas DLLs nativas do Windows e nenhuma DLL de rede como `wininet.dll`/`winhttp.dll`/`ws2_32.dll`):
   ```powershell
   objdump -p .\dist\LimpezaSegura.exe | Select-String "DLL Name:"
   ```
4. **Assinatura digital (Code Signing)**:
   - Este ambiente local não possui um certificado comercial de assinatura de código (Authenticode). Por isso, `dist\LimpezaSegura.exe` é compilado localmente **sem assinatura digital**, e o Windows SmartScreen pode exibir aviso em outros computadores. Você pode auditar todo o código-fonte e recompilar localmente sempre que desejar.

---

## Logs locais e privacidade

Os logs de cada limpeza ou simulação são gravados localmente em:
`%LOCALAPPDATA%\LimpezaSegura\logs\limpeza_AAAAMMDD_HHMMSS.log`

Cada linha registra apenas: **Data/Hora | Categoria | Caminho | Tamanho | Resultado**.
Nenhum conteúdo de documento, senha ou dado pessoal é lido ou gravado nos logs.
