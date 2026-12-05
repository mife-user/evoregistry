package console

import _ "embed"

// IndexHTML 内嵌零外部依赖的单文件可视化控制台，随单一二进制静态打包分发。
//
//go:embed index.html
var IndexHTML []byte
