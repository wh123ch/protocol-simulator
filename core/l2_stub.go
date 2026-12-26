//go:build !windows

package core

import "errors"

func GetNpcapInfo() NpcapInfo {
	return NpcapInfo{Available: false, Error: "当前平台暂未启用 Npcap L2 原始帧绑定（仅 Windows）"}
}

func ListNetworkAdapters() ([]NetworkAdapter, error) {
	return nil, errors.New("当前平台暂不支持 Npcap 网卡枚举（仅 Windows）")
}

func OpenL2(adapterName string, snaplen int, promisc bool, timeoutMs int, bpfFilter string) (L2Handle, error) {
	return nil, errors.New("当前平台暂不支持 Npcap L2 打开（仅 Windows）")
}
