# PQCDigSig

Cliente Android e servidor Linux para medir geração de chaves, assinatura
digital e verificação em uma troca de mensagens por TCP. O cliente tem duas
variantes, `clientAndroid10` e `clientAndroid16`.

## Baixar o projeto

```bash
git clone --recurse-submodules https://github.com/VitorGoulart/PQCDigSig.git
cd PQCDigSig
```

Em um clone existente, execute `git submodule update --init --recursive`
depois de atualizar o código. Os submódulos fixam as versões OpenSSL 3.5.7 e
liboqs 0.16.0. O script da liboqs aplica automaticamente o patch exigido
pelo projeto.

## Compilar e executar o servidor Linux

Em um host Linux x86-64, instale Git, Clang, CMake 3.25 ou mais recente,
Ninja, Make, Perl e os cabeçalhos de desenvolvimento do sistema. No Ubuntu,
use os seguintes comandos.

```bash
sudo apt update
sudo apt install git clang cmake ninja-build build-essential perl
```

Na raiz do projeto, compile as dependências estáticas e o servidor.

```bash
./tools/build-openssl.sh linux
./tools/build-liboqs.sh linux
cmake --preset linux-debug
cmake --build --preset linux-debug
```

Inicie o servidor antes de iniciar o cliente. Use o identificador da variante
que será executada no Android.

```bash
./build/linux-debug/server/tcc_server \
  --client clientAndroid16 --repetitions 30 --warmup 1 \
  --output build/server_measurements.csv
```

O servidor escuta em `0.0.0.0:62037` (TCP). Em um aparelho físico, use o IPv4
do host Linux alcançável pelo aparelho e permita essa porta no firewall
local. No emulador Android padrão executado no mesmo host, use `10.0.2.2`.

## Compilar e instalar o cliente Android

No mesmo ambiente Linux, instale o JDK 17 ou mais recente, as ferramentas de
linha de comando do Android SDK e os pacotes abaixo. Ajuste `ANDROID_HOME`
e `JAVA_HOME` aos caminhos da sua instalação.

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export JAVA_HOME="/caminho/para/o/jdk"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
sdkmanager --licenses
sdkmanager "platform-tools" "platforms;android-36" "ndk;30.0.15729638" "cmake;4.1.2"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/30.0.15729638"
```

Na raiz do projeto, compile as dependências para as duas ABIs que os APKs
de depuração incluem.

```bash
for abi in arm64-v8a x86_64; do
  ./tools/build-openssl.sh android "$abi"
  ./tools/build-liboqs.sh android "$abi"
done

cd android
./gradlew :app:assembleClientAndroid10Debug :app:assembleClientAndroid16Debug
```

Com a depuração USB habilitada no aparelho ou com o emulador iniciado, rode
um dos comandos abaixo a partir do diretório `android`.

```bash
# Android 10 ou mais recente (API 29+)
adb install -r app/build/outputs/apk/clientAndroid10/debug/app-clientAndroid10-debug.apk

# Android 16 ou mais recente (API 36+)
adb install -r app/build/outputs/apk/clientAndroid16/debug/app-clientAndroid16-debug.apk
```

Abra o app, informe o IPv4 do servidor e configure a mesma quantidade de
repetições e de aquecimentos usada no servidor (30 e 1 no exemplo). Use 0 em
ambos os lados para desativar o aquecimento. Inicie a execução e use a opção
de exportação do app para salvar o CSV do cliente. Para iniciar outra
execução, inclusive após erro ou cancelamento, inicie uma nova instância
do servidor.
