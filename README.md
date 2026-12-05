# license_gen

ITAssetPro 授权码生成工具。基于 RSA-2048 数字签名：私钥签发授权码，主程序用内置公钥验签，授权内容包含设备码、资产数量上限和到期时间。

## 构建

```bash
go build -o license_gen .
```

## 使用

```bash
# 生成 RSA 密钥对（输出到 keys/ 目录）
./license_gen keygen

# 签发授权码（不指定 --expire 为永久授权）
./license_gen issue --device <设备码> --assets <数量> --expire <YYYY-MM-DD>

# 解析授权码内容
./license_gen decode <授权码>

# 启动 Web 管理页面（默认 :8080）
./license_gen serve
```

`keygen` 生成密钥对后，将公钥复制到主程序 `internal/license/public.pem`；私钥用于签发，请妥善保管、不要分发。

## Web 管理页面

`serve` 启动后访问 http://127.0.0.1:8080 ，默认账号密码为 `admin` / `admin123`（定义在 `server.go` 顶部，部署前请修改）。

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 开源。
