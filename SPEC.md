# NaoIDL 规范（当前生成器）

本文说明 idl 仓库中的 naoidl.py 与 C++/Rust 模板当前实际接受和生成的 NaoIDL 行为。它是语法和代码生成的说明，不代替每个协议对方法语义、权限策略和兼容性承诺所作的定义。

本文中的“生成器”指同目录下的 naoidl.py 及 templates/。修改语法、语义校验或模板时，必须同步更新本文。NaOS 架构文档只链接到这里，不再维护另一份 IDL 规范。

## 1. 仓库布局与编译流程

仓库内的协议 schema 位于：

- system/：系统公共协议。
- internal/：实现内部协议，不自动成为公共 SDK。
- system/fragments/ 与 internal/fragments/：可被 include 的纯类型片段。

每个普通 .naidl 文件最多定义一个 protocol。纯类型片段不定义 protocol。解析器也可编译其他目录的 schema；上面的目录划分是本仓库的组织约定。scope 名称注册表和跨文件检查会扫描 system/ 与 internal/。

编译器运行在宿主机上。CMake 集成会为协议生成 C++ header、UAPI header、JSON manifest/metadata；Rust build script 可调用 Rust backend 生成对应 binding。生成文件属于构建产物，不应手工修改。

安装生成器依赖：

~~~sh
python3 -m pip install -r idl/requirements.txt
~~~

## 2. 源文件语法

### 2.1 文件结构

一个文件按以下顺序组成：

1. 一个 library 声明；
2. 零个或多个 include；
3. 零个或多个 struct、enum、bits 或 error 声明；
4. 可选的一个 protocol 声明，且必须位于文件末尾。

纯类型片段省略最后的 protocol 声明。include 文件中的 struct、enum、bits、error 会并入当前 schema；include 文件中的 protocol 不会并入当前 schema，且一个源文件本身仍只能有一个 protocol。

注释可用 # 或 //，从标记处延伸到行末。空格、制表符和换行不影响语法。

~~~naidl
library naos.system;

include "fragments/stat.naidl";

struct Example {
    u64 size @id(1);
};

protocol ExampleService
    @uuid("01234567-89ab-cdef-0123-456789abcdef")
    @revision(1)
    @features(0)
    @scope(50)
    @uapi_name("EXAMPLE_SERVICE") {
    method get @id(1) {
        u64 key @id(1);
    } -> {
        Example value @id(1);
    };
};
~~~

protocol、字段、方法和 enum 值上的 ID 必须显式写为 @id(N)。生成器按 ID 排序后编码；源文件中的书写顺序不决定 wire 顺序。reserve 声明用于保留未使用的 ordinal，不会向 wire 写入字段。

### 2.2 语法概要

下面的概要与 naoidl.py 中的 Lark grammar 对应。实际名称使用 ASCII 标识符；library 名称可由点分隔。

~~~ebnf
file              = library, { include }, { type_decl }, [ protocol ] ;
library           = "library", qualified_name, ";" ;
include           = "include", string_literal, ";" ;
type_decl         = struct | enum | bits | error ;

struct            = "struct", identifier, field_block, ";" ;
enum              = ("enum" | "bits" | "error"), identifier,
                    annotations, "{", { enum_value }, "}", ";" ;
enum_value        = identifier, annotations, ";" ;

protocol          = "protocol", identifier, annotations, "{",
                    { method | reserved_method }, "}", ";" ;
method            = "method", identifier, annotations,
                    [ field_block ], "->", [ field_block ], ";" ;
reserved_method   = "reserved", annotations, ";" ;

field_block       = "{", { field | reserved_field }, "}" ;
field             = type, identifier, annotations, ";" ;
reserved_field    = "reserved", annotations, ";" ;

annotations       = { flag_annotation | value_annotation } ;
flag_annotation   = "@", identifier ;
value_annotation  = "@", identifier, "(", [ value, { ",", value } ], ")" ;
value             = string_literal | integer | identifier ;

type              = primitive
                  | "bytes", "<", integer, ">"
                  | "string", "<", integer, ">"
                  | "string"
                  | "vector", "<", type, ",", integer, ">"
                  | "array", "<", type, ",", integer, ">"
                  | capability_type
                  | identifier ;

capability_type   = ("handle" | "client_end" | "server_end" | "kernel_view"),
                    "<", identifier, ",", [ rights ],
                    [ ",", ("move" | "duplicate") ], ">" ;
rights            = identifier, { "+", identifier } ;
primitive         = "bool" | "u8" | "u16" | "u32" | "u64"
                  | "i8" | "i16" | "i32" | "i64" | "f32" | "f64" ;
qualified_name    = identifier, { ".", identifier } ;
~~~

上面的 grammar 中 rights 的列表可为空；常用写法是一个或多个用 + 连接的权限名。注解值列表可包含字符串、整数或标识符，但注解没有通用的类型系统，具体格式由使用该注解的生成器代码决定。

### 2.3 include

include 路径是字符串，相对当前文件所在目录解析，可递归 include。编译器会拒绝 include 环、缺失文件、重复定义，以及 library 名与引入方不一致的片段。

被引入的声明按 include 顺序先于本文件声明。include 只导入类型声明，不提供跨文件 protocol composition。

## 3. 类型与边界

### 3.1 固定宽度类型

| NaoIDL 类型 | wire 表示 | 说明 |
| --- | --- | --- |
| u8、u16、u32、u64 | 同宽无符号整数 | 小端序 |
| i8、i16、i32、i64 | 同宽有符号整数 | 以对应宽度的二进制补码编码，小端序 |
| f32、f64 | IEEE 浮点数 | 32 或 64 位，小端序 |
| bool | u8 | 当前编译器将 bool 直接归一为 u8；没有单独的布尔 wire 类型或 0/1 校验 |
| 命名 enum | u32 | 仅允许 schema 中列出的值；未知值解码失败 |
| struct | 成员编码串接 | 成员按 @id 升序，无编译器插入的 padding |
| capability 字段 | u32 resource index | 对应 capability 随消息的资源表单独传输 |

struct 的每个成员都必须是固定大小类型；动态 bytes、string、vector 不能放入 struct。struct 不允许递归包含自身。

### 3.2 数组和动态值

| 类型 | 生成器边界 | 编码方式 |
| --- | --- | --- |
| array<T, N> | 1 ≤ N ≤ 256 | 固定大小，按元素顺序编码 |
| bytes<N> | 1 ≤ N ≤ 65536 | 方法消息中的动态字节序列 |
| string<N> | 1 ≤ N ≤ 65536 | 方法消息中的动态字节序列 |
| string | 无固定上限 | 方法消息中的动态字节序列，由消息上限约束 |
| vector<T, N> | 1 ≤ N ≤ 65536 | 方法消息中的动态序列；元素必须是固定大小类型 |

动态类型只可用于 method 的 request 或 response 字段。vector 的元素须有固定 canonical 大小；例如 vector<u32, 16> 合法，vector<bytes<8>, 16> 不受当前 generator 支持。

C++ 与 Rust 生成的 string 都以字节序列承载；Rust decoder 会校验 UTF-8，当前 C++ decoder 不执行同等 UTF-8 校验。跨语言协议应发送有效 UTF-8，并将两端校验差异视为当前实现限制。

### 3.3 Capability 类型

支持的资源形状为：

~~~naidl
handle<memory_object, memory_object_read + memory_object_map + transfer, duplicate>
client_end<stream, wait, move>
server_end<stream, transfer>
kernel_view<pci_function, inspect>
~~~

scope 名是 protocol 的 snake_case 名称；例如 protocol TerminalMaster 对应 terminal_master。resource 是通用 scope 通配符，只适用于资源字段，不要求接收资源的 scope 精确匹配。其他 scope 名必须在 system/ 或 internal/ 中有对应 protocol，否则生成失败。

ownership 可写 move 或 duplicate；省略时默认为 move。它决定资源转移表中要求的操作。资源值在 wire payload 中只是 u32 索引，真实 handle 不会被序列化进 payload。生成的验证器会检查索引范围、重复使用、资源数量、binding 类型、scope 和声明的 rights。

单个 protocol 每个方法方向最多可携带 64 个资源。数组、向量和 struct 的资源字段按其最大数量递归计入此上限。

当前 grammar 接受 kernel_view，但 C++ 的类型映射尚未生成对应的 C++ 资源包装类型；在补齐双后端代码生成前，不应把它当作可移植的 C++/Rust 协议字段使用。

## 4. 标识、版本与 wire contract

### 4.1 Protocol identity

每个 protocol 必须有格式为 UUID 的 @uuid 字符串。生成器会转成小写并写入 descriptor 与 manifest。@revision 默认为 1，且必须为正整数；@features 默认为 0，写入 descriptor 和 manifest。生成器不会根据旧 schema 自动判断 revision 变化是否兼容。

@scope 是 capability metadata 中使用的数值 scope。当前仓库的 system/ 与 internal/ protocol 均应显式声明唯一的正数 scope，并通过 check-collisions 检查 UUID 与 scope 冲突。单文件生成若省略 @scope，生成器会从 UUID 派生一个确定值；但该隐式值不适合作为仓库 schema 之间稳定、可读的 scope 声明，且不能供其他资源字段按名称引用。

UUID、method ID、field ID、enum value ID、scope 和 UAPI 名称都是 schema ABI 的一部分。不要因重命名源文件或美化命名而改变它们。当前生成器不会对比历史 manifest，因此兼容性审查由协议维护者负责。

### 4.2 字段顺序与布局

字段和方法 ID 必须是唯一的正整数。方法 ID 与 reserved method ID 范围为 1..256；request、response、struct 的字段 ID 只校验为唯一正数，没有额外的上限。reserved field ID 必须唯一且不能与同一字段块中的实际字段重合。reserved method ID 不能与 active method ID 重合。

ID 是稳定的序号和排序依据，不是每个字段都带上的 TLV 标签。固定字段按 ID 升序紧密编码；ID 空洞不占 wire 字节。解码器按当前 schema 的固定布局解码，并拒绝不符合布局或边界的数据。因此新增、删除、移动字段是否兼容不能只凭空出的 ID 判断。

enum、bits、error 都使用显式 @id 值。非空的 enum 在 C++ 和 Rust 中作为 u32 类型生成；解码遇到未列出的值会失败。加 @uapi_name 的 enum 则生成 UAPI 常量，不生成 typed enum codec。当前生成器不会区分 bits 与 error 的运行时语义，它们和 enum 使用相同的 value 表示。

### 4.3 方法消息布局

每个 method 有 request 和 response 两个字段块；空块可省略。字段按 ID 排序。固定大小字段紧密写入 little-endian header，不插入自然对齐 padding。

动态字段分两类：

- 默认 descriptor 模式：header 为每个动态字段写入两个 u32，即相对消息起点的 payload offset 和元素数/字节数。
- 使用 @inline：不为该字段写 descriptor；其数据仍位于固定 header 后的动态 payload 区。

动态 payload 依动态字段的 ID 顺序紧密排列，不插入 padding。一个消息中的动态字段必须全部为 inline，或全部使用 descriptor，不能混合。

@length_field("field_name") 指出另一个固定字段承载该动态值的长度。bytes/string 的长度单位是字节，vector 的长度单位是元素数。编码器要求长度字段与实际长度相等；schema 作者应将它声明为足以容纳长度的整数。没有 @length_field 的 inline 字段用 payload 剩余长度确定，且必须是最后一个动态字段。

生成的 decoder 检查消息总长、offset 连续性、上界和整数溢出；拒绝不连续、越界或有未消费尾部数据的 payload。动态向量元素必须能按固定 canonical 大小编码。

### 4.4 最大消息长度和资源数量

@max_bytes(N) 可标在 method 上。当前 generator 将缺少该注解的方法按 65536 计，并把所有 method 注解值的最大值用作 protocol descriptor 的 max_request 和 max_response。它不是当前生成器中的逐方法上限；需要具体 payload 长度时，仍须使用有界类型和协议自身校验。

生成的 descriptor 同时包含最高 method ID、已声明 method bitmap、每个 method 所需的 rights，以及该 protocol 的最大资源数。生成器拒绝超过 64 个资源的 protocol。

## 5. 注解

注解语法统一，但其意义取决于声明位置。下面的表格列出当前生成器和模板实际读取的注解。

### 5.1 Protocol 注解

| 注解 | 作用 |
| --- | --- |
| @uuid("...") | 必填。Protocol UUID。 |
| @revision(N) | 正整数版本，默认 1。 |
| @features(N) | 整数 feature 位，默认 0；生成器不解释各 bit。 |
| @scope(N) | 数值 capability scope；仓库 schema 应显式声明。 |
| @uapi_name("NAME") | 生成 UAPI protocol/method 宏使用的名称前缀；缺省为 protocol 名。 |
| @scope_name("NAME") | scope 宏的名称；缺省为 @uapi_name，再缺省为 protocol 名。它只命名 scope，不改变 @scope 数值。 |
| @allow_oneway | 设置 protocol descriptor 的 allow-oneway flag。 |

例如 @uapi_name("DIRECTORY") 决定方法 UAPI 名称前缀；@scope(3) 是传入 descriptor 的数值；@scope_name("DIRECTORY") 决定符号 scope 名。scope_name 与 uapi_name 可以不同。

例如 protocol 名为 Directory，method 名为 open，配置 @uapi_name("DIRECTORY")、@scope(3) 后，会生成 `NAOIDL_DIRECTORY_METHOD_OPEN`，scope 的数值为 3。若另设 @scope_name("DIR_HANDLE")，scope 符号名变为 `NA_SCOPE_DIR_HANDLE`（对应 `NAOIDL_DIR_HANDLE_SCOPE`）；method UAPI 名称和 scope 数值都不因此改变。

### 5.2 Method 注解

| 注解 | 作用 |
| --- | --- |
| @id(N) | 必填 method ordinal，范围 1..256。 |
| @uapi_name("NAME") | 覆盖该方法生成的 UAPI 名称后缀。 |
| @rights(name, ...) | 声明调用该方法所需的 protocol rights；只接受已注册的 named right。 |
| @max_bytes(N) | 参与生成 protocol 级 max_request/max_response 的最大值计算。 |
| @errors(E1, E2, ...) | 声明该方法的 domain error 集；生成器将其编码为负 POSIX errno 值。 |
| @concurrent | 在 manifest 中标记该方法为 concurrent。 |
| @oneway 或 @oneway_best_effort | 将生成 binding 的方法形状标为 one-way。 |

@errors 的名称必须存在于 naoidl.py 的 ERRNO_VALUES 表，重复名称会报错。当前可用名称为：

~~~text
E2BIG EACCES EAGAIN EALREADY EBADF EBUSY ECHILD EDEADLK EDOM
EEXIST EFAULT EFBIG EIDRM EINTR EINVAL EIO EISDIR ELOOP EMFILE
EMLINK EMSGSIZE ENAMETOOLONG ENFILE ENODEV ENOENT ENOEXEC ENOMEM
ENOSPC ENOSYS ENOTBLK ENOTDIR ENOTEMPTY ENOTSUP ENOTTY ENXIO
EOPNOTSUPP EOVERFLOW EPERM EPIPE EPROTO ERANGE EROFS ESRCH ESTALE
ETIMEDOUT EXDEV
~~~

表中的名称以 naoidl.py 的 ERRNO_VALUES 为准；新增 errno 必须同时更新生成器映射和本规范。

### 5.3 Field、enum 与 reserved 注解

| 注解 | 声明位置 | 作用 |
| --- | --- | --- |
| @id(N) | 字段、enum value、reserved field、reserved method | 必填 ordinal。 |
| @inline | method 动态字段 | 使用消息末尾 inline payload，不写 offset/count descriptor。 |
| @length_field("name") | method 动态字段 | 指定承载动态值长度的固定字段。 |
| @uapi_name("NAME") | enum/bits/error | 生成 NA_NAME_VALUE 常量，不生成 typed enum codec。 |
| @uapi_name("NAME") | reserved method | 为保留 method ID 生成 NA_METHOD_NAME 占位宏。 |

reserved field 只需要 @id；reserved method 必须有 @id，可选择 @uapi_name。reserved ordinal 不会被生成成普通方法或字段，不允许重新使用。

### 5.4 注解处理规则

生成器不是一个会拒绝所有未知注解的严格注解检查器。大多数未识别注解会被保留在 manifest 中，但不会因此自动获得运行时语义。不要依据 ADR、注释或其他工具的行为推断注解已被实现；应以本文的已支持列表和生成模板为准。

## 6. Rights 注册表

生成器仅允许以下通用 meta rights 用于资源 disposition：

~~~text
duplicate  transfer  wait  inspect
~~~

方法 @rights 只接受 named protocol rights；资源类型的 rights 列表可以使用 meta rights 和 named rights。所有名称都须已登记在 naoidl.py 的 META_RIGHTS 或 NAMED_RIGHTS。未知名称是编译错误。新增 named right 时，需修改生成器注册表并同步对应 UAPI ABI 定义。

当前 named-right 名称如下：

| 分组 | 名称 |
| --- | --- |
| Terminal | terminal_read, terminal_write, terminal_control, terminal_watch, terminal_admin |
| ServiceDirectory | service_directory_admin, service_directory_system_manager, service_directory_create_view |
| Process | process_wait, process_inspect, process_job_control, process_start |
| SystemStatus / SystemInfo | system_status_inspect, system_status_process_list, system_info_inspect, system_info_publish |
| MemoryObject | memory_object_read, memory_object_write, memory_object_map, memory_object_info, memory_object_seal |
| Display | display_writer |
| BlockDevice | block_inspect, block_read, block_write, block_flush, block_discard |
| VFS | vfs_lookup, vfs_mount, vfs_inspect |
| Namespace/mount | namespace_route, mount_control, block_factory_inspect, block_factory_acquire, mount_ticket_control, mutation_ticket_control |
| PCI function | pci_function_route_interrupt, pci_function_read_config, pci_function_grant_driver, pci_function_open_bar, pci_function_create_dma_domain, pci_function_bind_device_resources |
| PCI block catalog | pci_block_catalog_list, pci_block_catalog_open |
| Interrupt source | interrupt_source_bind, interrupt_source_wait, interrupt_source_mask, interrupt_source_ack |

Named-right 的 bit 与 C++/Rust 符号由 naoidl.py 注册表给出；权限名称相同不代表不同 protocol 间的 bit 具有可互换语义。Protocol scope 与 named right 一起构成权限检查上下文。

## 7. Manifest 与生成产物

### 7.1 ABI manifest

每个 protocol 生成 protocol.abi.json。manifest 包含：

- library、protocol、UUID、revision、features 和注解；
- struct、enum、method、request/response 字段和 reserved ID；
- method concurrency 标记及 domain error 列表；
- 每个协议引用的 named-right 名称与 bit；
- 字段布局、schema_hash 和 include 来源。

schema_hash 是对排序后的规范化 JSON 内容计算的 SHA-256；included 来源列表在计算 hash 后添加，因此仅移动 include 文件位置不会改变该 hash。Manifest format 当前为 2。格式随生成器演进，消费者应检查 format 字段。

### 7.2 C++ 产物

generate 命令为 protocol 生成：

~~~text
protocol.abi.json
protocol.hpp
protocol_types.hpp
protocol_client.hpp
protocol_server.hpp
protocol_kernel_dispatch.hpp
protocol_uapi.h
protocol_metadata.json
~~~

protocol.hpp 和 protocol_types.hpp 当前包含同一组主要类型、codec 与 descriptor 定义。UAPI index 将各 protocol 的 scope 和方法编号导出为 NA_SCOPE_* 与 NA_METHOD_* 宏。

### 7.3 Rust 产物

generate-rust 为 protocol 生成 ABI manifest 和 Rust module。module 名由 Protocol 名转换为 snake_case；generate-rust-index 从一组 schema 生成 module index。Rust backend 与 C++ backend 共用 protocol manifest 与 wire 规则，不应维护单独的 method ordinal 或 payload layout。

### 7.4 当前命令

~~~sh
# 生成单个 protocol 的 C++ binding 和 manifest
python3 idl/naoidl.py generate idl/system/stream.naidl build/idl-cpp

# 生成单个 protocol 的 Rust binding 和 manifest
python3 idl/naoidl.py generate-rust idl/system/stream.naidl build/idl-rust

# 生成 UAPI index
python3 idl/naoidl.py generate-index idl/system build/naos/generated/system/index.h

# 检查 manifest 可重复生成，且 method ID 有效
python3 idl/naoidl.py test idl/system/stream.naidl

# 检查 UUID/scope 冲突及 UAPI named-right 覆盖
python3 idl/naoidl.py check-collisions idl/system idl/internal
~~~

generate-system 还会遍历指定目录中的 protocol，执行 collision 与单 schema 检查，生成 C++ 产物、UAPI index，并可选写入 stamp 文件。

## 8. 生成器校验

当前编译器会拒绝：

- 缺失或格式错误的 protocol UUID、非正 revision；
- method、field 或 reserved ID 缺失、非正、重复或互相冲突；method ID 超过 256；
- 未知 resource scope 或 rights；
- 不符合边界的 bytes/string/vector/array；
- include 环、找不到 include、library 不匹配或重复类型定义；
- 重复 enum ID、重复 domain error、未知 errno；
- struct 包含动态字段、method 混用 inline 与 descriptor 动态字段，或 inline remainder 字段不是最后的动态字段；
- 超过 64 个最大资源槽位的 protocol；
- 被检查 schema 集合中的重复 UUID/scope。

不同命令执行的检查不完全相同。generate 单文件不会代替 check-collisions 执行全仓 UUID/scope 冲突检查；generate-system 和 check-collisions 才负责这类集合检查。

## 9. 当前实现限制

以下项目容易被误认为已由注解或语法启用，特列出当前边界：

- 不支持 union、optional field、map、跨 protocol composition、显式底层 enum 类型、自动历史 manifest 兼容检查。
- enum、bits、error 在 AST/manifest 中统一为 enum value 列表；bits 没有单独的 bitmask 校验，error 声明也没有单独的错误传输语义。
- @idempotent 和 @experimental 当前只会作为普通注解数据保留，不触发 retry policy、实验协议排除或 ABI 发布门禁。
- @concurrent 会写入 manifest，但生成的 Rust serve loop 仍按 endpoint 串行派发。
- @oneway 和 @oneway_best_effort 会改变生成的 client/server method 形状；当前 descriptor 的 oneway bitmap 仍由全零数组生成，不能仅凭注解认定 kernel descriptor 已启用 one-way method。
- @max_bytes 的当前效果是协议级聚合最大值，不是逐方法独立限制。
- kernel_view 可被 parser 识别，但当前 C++ 类型映射尚不完整。
- 任意未识别注解不会自动报错，也不代表运行时实现了相应行为。
- Rust 字符串 decoder 执行 UTF-8 校验，C++ decoder 目前不做同等校验。

维护者若要让这些行为成为跨语言规范承诺，必须先完成相应 parser、manifest、C++/Rust template 和相关运行时代码，再更新本文。
