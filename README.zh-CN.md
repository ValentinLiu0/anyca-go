# AnyCA（Go 实现）

AnyCA 是一个 CA 管理工具与 OCSP 响应服务。私钥保存在 PKCS #11 HSM 中，CA
配置、已签发证书记录和吊销记录保存在 SQLite 中；命令行工具负责签发证书和
管理 CA，服务程序通过 HTTP 提供 OCSP 响应。

本仓库是 C 版 AnyCA 的 Go 实现，保持与 C 版相同的 SQLite 数据库结构、
命令名称与输出以及 OCSP 报文格式。配置来自显式指定的文件：HSM 提供者、
证书配置档和服务端设置各有一个 YAML 文件，数据库位置则由命令行参数指定。
可执行文件命名为 `anyca-cli` 和 `anyca-server`。

- 使用 HSM 生成的 RSA、ECDSA 或 ML-DSA 密钥创建自签名根 CA，或导入已有
  CA 证书和密钥。
- 从 PKCS #10 请求签发证书（`cert issue`），或生成自签名证书
  （`cert new-root`）；支持证书策略、用途模板和扩展模板。
- 自动生成 OCSP 签名证书，并与 CA 一起记录。
- 一个进程可使用多个 PKCS #11 模块，通过 RFC 7512 PKCS #11 URI 和 AnyCA
  的 `provider=` 扩展选择密钥。
- 按需或由服务定时发布 DER 格式的 CRL 和 CA 证书。
- 在 `/ocsp/<endpoint>` 提供 OCSP 响应，支持 nonce 回显、`nextUpdate`、
  preferred signature algorithms 扩展和 RFC 6960 授权规则。
- CLI 修改数据库后，运行中的服务会自动重新加载 CA 配置，无需重启。

## 架构

库与程序分离：程序负责参数解析、日志、信号和退出码；库负责全部 CA 状态和
协议逻辑。

```
cmd/anyca-cli        cmd/anyca-server
      |                    |
internal/cli        internal/server     程序层：选项、输出、HTTP、
      \                   /             定时任务、信号处理
       \                 /
            pkg/core                     进程级运行状态：
             /      \                    存储、HSM 管理器、受管 CA
        pkg/ca   pkg/store                单个 CA 运行对象与持久化
           |         |
   pkg/{cert,crl,ocsp}                   协议与证书构造
           |
        pkg/x509util                     X.509 名称、OID、序列号、扩展与
           |                             签名方案
   pkg/{hsm,pkcs11uri,config,fileutil,version}    HSM、URI、配置与文件适配
           |
   Go 标准库、otpki/pkcs11（purego）、modernc.org/sqlite、yaml.v3
```

依赖规则：

- `pkg/*` 不导入 `internal/*` 或 `cmd/*`，可在其他程序中直接复用。
- `internal/cli` 与 `internal/server` 只依赖 `pkg/core` 和叶子包，二者互不
  依赖。
- `pkg/core` 是普通对象，没有全局会话语义；同一进程可创建多个 `Core`，所有
  导出方法均可并发调用。PKCS #11 模块的初始化和释放由 `pkg/hsm` 在进程级按
  引用计数管理，多个 `Core` 共享同一模块实例。刷新替换 CA 列表后，调用方
  已持有的 CA 运行对象仍然有效。
- 叶子包只依赖标准库或少量专用库；`pkg/x509util` 只依赖标准库，例如
  `pkg/ocsp` 不依赖 HSM 或数据库，只接受 `crypto.Signer`。
- `pkg/hsm` 与 `pkg/pkcs11uri` 不依赖 AnyCA 配置结构：`pkg/core` 将
  `hsm_providers` 条目映射为 `hsm.Provider`，URI 与提供者的匹配由
  `pkg/config` 负责。

### 库包

| 包 | 职责 |
| --- | --- |
| `pkg/version` | 版本与修订号。 |
| `pkg/config` | 严格加载 HSM 提供者、证书配置档和服务端 YAML 文件；拒绝未知/重复键、别名、多文档和超大文件。同时负责将 PKCS #11 URI 匹配到已配置的提供者。 |
| `pkg/fileutil` | 原子文件替换，供 CA/CRL 发布和 CLI 输出共用。 |
| `pkg/x509util` | `cert`、`crl`、`ocsp` 共用的 X.509 原语：OID、可分辨名称、序列号、扩展、密钥用途、签名方案与签名验证。 |
| `pkg/store` | SQLite 持久化：CA 身份与配置、证书记录、吊销记录、CRL 编号和 `data_version` 变更检测。 |
| `pkg/pkcs11uri` | PKCS #11 URI 解析/构造、PIN 文件读取，以及 `provider=` 扩展。 |
| `pkg/hsm` | PKCS #11 模块与令牌：按 PIN 缓存登录、密钥生成/查找/删除、PIN 修改、随机数、RSA/ECDSA/ML-DSA 签名。 |
| `pkg/cert` | X.509 证书构造、PKCS #10 解析与证书配置。 |
| `pkg/crl` | X.509 v2 CRL 构造与签名。 |
| `pkg/ocsp` | RFC 6960 请求解析与响应生成，包括 nonce、响应扩展和 preferred signature algorithms。 |
| `pkg/ca` | CA 运行对象：CA 证书、OCSP 签名者、颁发者哈希、RFC 6960 授权与名称/端点校验。 |
| `pkg/core` | 库门面：打开存储和 HSM 管理器、加载 CA 配置、维护受管 CA、发布 CA 证书和 CRL。访问器最多每秒检查一次 `data_version`；`Refresh` 立即检查。 |

### 程序

- `cmd/anyca-cli`：管理命令行，由 `internal/cli` 实现 `ca`、`cert`、`crl`、
  `hsm` 四组命令及精确的选项、帮助和错误输出。
- `cmd/anyca-server`：网络服务，由 `internal/server` 实现 HTTP 传输、OCSP
  响应、按 IP 限流、连接数限制、60 秒 CRL 调度和优雅退出。

## 目录结构

```
cmd/
  anyca-cli/main.go          入口：cli.Main(os.Args, ...)
  anyca-server/main.go       入口：server.Main(os.Args, ...)
internal/
  cli/                       CLI 参数处理与命令实现
  server/                    HTTP 服务、OCSP 响应、CRL 调度
pkg/
  version/  config/  store/  pkcs11uri/  hsm/
  x509/  cert/  crl/  ocsp/  ca/  core/
go.mod  go.sum
```

测试文件与被测包位于同一目录（`*_test.go`）。

## 构建

需要 Go 1.27.4 或更新版本（见 `go.mod`）。

```sh
go build ./cmd/anyca-cli
go build ./cmd/anyca-server
go test ./...
go vet ./...
```

构建在当前目录生成 `anyca-cli` 和 `anyca-server`。

版本字符串为 `0.1.0-<git 短提交号>`。修订号来自 `go build` 在 git 工作区内
自动嵌入的 VCS 信息（取提交号前 7 位）；没有提交的构建报告
`0.1.0-unknown`。也可显式指定：

```sh
go build -ldflags \
  "-X github.com/ValentinLiu0/anyca/pkg/version.Revision=<hash>" \
  -o bin/ ./cmd/anyca-cli ./cmd/anyca-server
```

依赖：

- 标准库密码学包：`crypto/x509`、`crypto/rsa`、`crypto/ecdsa`、
  `crypto/mldsa`、`encoding/asn1` 等。
- `github.com/otpki/pkcs11`（raw PKCS #11 层）：HSM 访问。禁用 cgo 时使用
  purego，因此编译不需要 C 工具链，所有目标都可以用 `CGO_ENABLED=0` 交叉
  编译。
- `modernc.org/sqlite`：纯 Go SQLite 驱动，不依赖 cgo。
- `gopkg.in/yaml.v3`：配置解析。
- `golang.org/x/sys`：平台调用。

`pkg/ocsp` 为项目内实现，因为标准库的 OCSP 支持无法生成 nonce 和
preferred signature algorithms 等响应扩展。相同请求和时间下，其输出已与 C
实现逐字节一致。

## 配置

不再有单一的共享配置文件，每个程序通过显式路径读取所需内容：

```
anyca-cli -d store.db -m hsm-providers.yaml -p certificate-profile.yaml ca list
anyca-server -d store.db -m hsm-providers.yaml -s server.yaml
```

- `-d`/`--database <path>`：SQLite 数据库文件。使用数据库的命令（`ca`、
  多数 `cert` 命令和 `crl publish`）需要该参数；`hsm` 命令和
  `cert new-root` 不打开数据库。该值是普通文件系统路径；SQLite DSN 形式
  （`?` 参数、`file:` URI 和 `:memory:`）会被拒绝。
- `-m`/`--hsm-config <path>`：HSM 提供者文件，两个程序都必填。
- `-p`/`--profile <path>`：证书配置档文件。可选；选择配置档的命令需要它。
- `-s`/`--server-config <path>`：服务端文件，包含必填的 `http` 段和可选的
  发布目录；服务端必填。
- `--crl-publish-path` 与 `--cacerts-publish-path`：CLI 的发布目录；服务端
  从自己的文件读取同名配置项。两个程序创建目录时会加上组写权限和 setgid
  位，使 root 与服务账号可以写入同一目录；已存在的目录保持原权限。Debian
  软件包安装时会修正自身 `/opt/anyca/{crl,cacerts}` 树的权限。

HSM 提供者位于 `-m/--hsm-config` 指定的文件；
[hsm-providers.yaml](hsm-providers.yaml) 是示例。文件中只有
`hsm_providers` 一个顶层键，至少包含一个条目；每个条目必须有唯一的 `name`
和 `library`，可选的 `model` 与 `serial` 用于匹配省略 `provider=` 的
PKCS #11 URI。

证书配置档位于 `-p/--profile` 指定的文件；
[certificate-profile.yaml](certificate-profile.yaml) 是示例。每个配置档可
包含以下三部分中的任意组合，只有出现的部分才添加对应扩展：

| 部分 | 键 | 扩展 |
| --- | --- | --- |
| `usage` | `basic_usages`、`enhanced_usage_oids` | keyUsage、extendedKeyUsage |
| `policy` | `cps` | certificatePolicies |
| `template` | `aia`、`crl_uris` | authorityInfoAccess、cRLDistributionPoints |

配置档还可以用两个顶层开关控制密钥标识扩展：`subject_key_identifier` 和
`authority_key_identifier`，默认均为 `true`；设为 `false` 即省略对应扩展。
`authorityKeyIdentifier` 仅在证书有签发者证书时添加（自签名根证书没有），
`cert issue` 上的 `--no-aki`/`--no-ski` 仍然可以省略对应扩展。如果配置档为
CA 证书添加 `authorityKeyIdentifier`，或为终端实体证书添加
`subjectKeyIdentifier`，签发时会输出警告；把对应开关设为 `false` 即可省略。

在 `ca create`、`cert new-root` 和 `cert issue --basic` 上用
`--certificate-profile` 选择配置档；`ca create` 默认使用 `ca` 配置档。

`-s/--server-config` 指定的服务端文件包含监听器和发布目录：

```yaml
http:
  address: "127.0.0.1"
  port: 8080
crl_publish_path: "./crl"
cacerts_publish_path: "./cacerts"
```

`http` 为必填；发布目录可选，配置后服务端会定时发布 CRL 和 CA 证书。服务端
还接受 Go 版新增的 `http.tls_cert_file`、`http.tls_key_file` 和
`http.trusted_proxies`。[server.example.yaml](server.example.yaml) 是示例。

C 版的 `config.yaml` 不再读取：把 `hsm_providers` 移到 `-m/--hsm-config`
指定的文件，把 usage/policy/template 目录改写为 `certificate_profiles`
条目并放到 `-p/--profile` 指定的文件，把 `http` 和发布目录移到
`-s/--server-config` 指定的文件，把原来的 `store.path` 改为
`-d/--database` 参数。

所有加载器都刻意保持严格：HSM 提供者文件、证书配置档文件和服务端文件都拒绝
未知键、重复键、别名、多文档和超大内容；数据库路径不从 YAML 读取。

## 命令行

`anyca-cli --help` 列出命令组；`anyca-cli <组> --help` 和
`anyca-cli <组> <子命令> --help` 显示子命令与选项。

```
anyca-cli ca    create | import | list | update | delete | publish-crl | ocsp-renew
anyca-cli cert  issue | new-root | record | revoke | list
anyca-cli crl   publish
anyca-cli hsm   list | token-info | key-list | key-info | fetch-uri | search-key |
                keygen | keydel | pin-set
```

命令名与成功/错误消息除程序名外均与 C 版一致；共享配置改为显式的选项文件
后，部分选项与 C 版不同（见上文）。私钥只在 HSM 内生成和使用，CLI 只读取
公钥和证书。

## 服务

`anyca-server -d store.db -m hsm-providers.yaml -s server.yaml` 提供：

- `GET /ocsp/<endpoint>/<base64 请求>` 与 `POST /ocsp/<endpoint>/`
  （`application/ocsp-request`）。GET 在 endpoint 之后的路径中携带 DER 请求的
  标准带填充 Base64，POST 在请求体中携带 DER 请求。响应类型为
  `application/ocsp-response`。
- `POST /acme/...` → `501 Not Implemented`。
- 未知路径 → `400`；不支持的方法 → `405`；分块 POST → `501`；缺少
  `Content-Length` → `411`；请求体超过 10 KiB → `413`；SingleRequest 超过
  32 个 → OCSP `malformedRequest`。
- 按客户端 IP 的令牌桶限流（`requests_per_second`、`request_burst`，默认
  1000 请求/秒、突发 2000），超限返回 503；连接数上限由
  `max_connections` 控制（默认 1024）。
- 同时设置 `http.tls_cert_file` 与 `http.tls_key_file` 时启用原生 TLS
  （最低 TLS 1.2）。否则请在反向代理终止 TLS，并让监听地址保持在回环地址。
- `http.trusted_proxies` 列出可信反向代理的地址或 CIDR；只有直接对端属于
  该列表时才解析 `X-Forwarded-For`。解析从右向左进行，客户端自行添加的头部
  条目无法改变其限流身份。未配置时，代理后的所有客户端共用一个令牌桶。

显式指定数据库、HSM 提供者文件和服务端文件、证书配置档文件、CLI 发布目录
参数以及 TLS、可信代理选项是 Go 版新增的配置方式；C 版 `config.yaml` 不再
读取。

服务启动时加载 CA 列表，在配置了发布目录时发布 CA 证书和 CRL；之后每 60
秒检查各 CA 的 CRL 周期并按需重新发布。`SIGINT`/`SIGTERM` 触发优雅退出。

## 与 C 实现的差异

- 可执行文件为 `anyca-cli` 和 `anyca-server`，C 版使用
  `anyca_cli`/`anyca_server`。版本格式（`0.1.0-<git 短提交号>`）和
  `unknown` 回退与 C 版一致。
- HTTP 传输使用 `net/http` 而非 libwebsockets，路由、状态码、请求大小限制
  和 OCSP 错误映射保持一致。
- 限流按对端 IP 而非 `host:port`，与 C 服务的 `lws_get_peer_simple` 行为
  一致；配置 `http.trusted_proxies` 后，只有直接对端是可信代理时才采用
  `X-Forwarded-For` 中的客户端地址。
- HSM 提供者存放在 `-m/--hsm-config` 指定的文件中，而不是共享配置里。
- 证书配置档把 C 版的 usage、policy、template 三个目录合并为一个
  `certificate_profiles` 条目，用 `--certificate-profile` 选择；配置档存放在
  `-p/--profile` 指定的文件中，而不是共享配置里。
- 服务端的 `http` 段和发布目录存放在 `-s/--server-config` 指定的文件中；
  不再有共享配置文件，数据库路径通过 `-d/--database` 传入。
- Go 库没有全局 core/会话，由程序创建 `core.Core`。
