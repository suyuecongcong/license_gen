package main

import (
	"fmt"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "keygen":
		err = runKeygen()
	case "issue":
		err = runIssueCmd(os.Args[2:])
	case "decode":
		if len(os.Args) < 3 {
			fmt.Println("用法: license_gen decode <授权码>")
			os.Exit(1)
		}
		err = runDecode(os.Args[2])
	case "serve":
		addr := ""
		if len(os.Args) >= 3 {
			addr = os.Args[2]
		}
		err = runServe(addr)
	default:
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func runIssueCmd(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("用法: license_gen issue --device <设备码> --assets <数量> --expire <YYYY-MM-DD>")
	}

	var deviceCode, expireDate string
	var assetLimit int

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--device":
			i++
			if i < len(args) {
				deviceCode = args[i]
			}
		case "--assets":
			i++
			if i < len(args) {
				n, err := strconv.Atoi(args[i])
				if err != nil {
					return fmt.Errorf("无效的资产数量: %s", args[i])
				}
				assetLimit = n
			}
		case "--expire":
			i++
			if i < len(args) {
				expireDate = args[i]
			}
		}
	}

	if deviceCode == "" || assetLimit == 0 {
		return fmt.Errorf("缺少必要参数: --device, --assets")
	}

	return runIssue(deviceCode, assetLimit, expireDate)
}

func printUsage() {
	fmt.Println("ITAssetPro 授权码生成工具")
	fmt.Println()
	fmt.Println("命令:")
	fmt.Println("  keygen                          生成 RSA 密钥对")
	fmt.Println("  issue --device DEV --assets N [--expire YYYY-MM-DD]")
	fmt.Println("                                  签发授权码（不指定 --expire 为永久授权）")
	fmt.Println("  decode <license-key>            解析授权码内容")
	fmt.Println("  serve [addr]                    启动 Web 管理页面 (默认 :8080)")
}
