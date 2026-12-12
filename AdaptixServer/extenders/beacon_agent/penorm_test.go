package main

// penorm_test.go —— 用真实产物验证 peNormalize 的效果（不联网、不需要服务端）
//
// 用法：
//   PENORM_TEST_PE=/path/to/agent.x64.exe GOTOOLCHAIN=auto go test -run TestPENormalize -v
//
// 断言：
//   1) 输出与输入等长（只改头，不改大小）
//   2) PE 头前后 64 字节内发生变化（至少时间戳变了）
//   3) RICH 标记存在（"Rich" 出现在 e_lfanew 之前）
//   4) 校验和字段非 0 且与重算一致

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

func TestPENormalize(t *testing.T) {
	path := os.Getenv("PENORM_TEST_PE")
	if path == "" {
		t.Skip("PENORM_TEST_PE 未设置，跳过")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读文件失败: %v", err)
	}
	if raw[0] != 'M' || raw[1] != 'Z' {
		t.Fatalf("不是 PE 文件: %s", path)
	}

	out := peNormalize(raw, 424242)

	/* 可选：把归一化结果写出来，方便本地跑一遍连通性验证
	   PENORM_TEST_OUT=/tmp/agent.norm.exe go test -run TestPENormalize */
	if outp := os.Getenv("PENORM_TEST_OUT"); outp != "" {
		if err := os.WriteFile(outp, out, 0644); err != nil {
			t.Fatalf("写输出失败: %v", err)
		}
		t.Logf("已写出归一化产物: %s (%d 字节)", outp, len(out))
	}

	if len(out) != len(raw) {
		t.Fatalf("长度变了: %d -> %d", len(raw), len(out))
	}
	if bytes.Equal(out, raw) {
		t.Fatalf("完全没变，归一化没生效")
	}

	peOff := int(binary.LittleEndian.Uint32(out[0x3C:]))
	if peOff <= 0 || peOff > len(out) {
		t.Fatalf("e_lfanew 异常: 0x%x", peOff)
	}

	// RICH：必须在 e_lfanew 之前出现 "Rich"
	if !bytes.Contains(out[:peOff], []byte("Rich")) {
		t.Errorf("没有写入 RICH header（e_lfanew=0x%x）", peOff)
	}

	// 时间戳：必须是过去、且不等于原值
	oldTS := binary.LittleEndian.Uint32(raw[peOff+8:])
	newTS := binary.LittleEndian.Uint32(out[peOff+8:])
	if newTS == oldTS {
		t.Errorf("TimeDateStamp 没变: 0x%08x", newTS)
	}
	if newTS > 4102444800 { // 2100-01-01，明显不合理的未来时间
		t.Errorf("TimeDateStamp 不合理: 0x%08x", newTS)
	}

	// 校验和：非 0，且与 peChecksum 重算一致
	optSize := int(binary.LittleEndian.Uint16(out[peOff+20:]))
	ckOff := peOff + 24 + 64
	if ckOff+4 <= len(out) {
		got := binary.LittleEndian.Uint32(out[ckOff:])
		if got == 0 {
			t.Errorf("CheckSum 为 0")
		}
		cp := make([]byte, len(out))
		copy(cp, out)
		// peChecksum 会临时把字段清零，这里直接在副本上验证可重复
		want := peChecksum(cp, ckOff)
		if want != got {
			t.Errorf("CheckSum 不自洽: 字段=0x%08x 重算=0x%08x", got, want)
		}
	} else {
		t.Logf("optSize=%d 跳过校验和检查", optSize)
	}

	// 段名：不应再有 mingw 专属名
	secOff := peOff + 24 + optSize
	nsec := int(binary.LittleEndian.Uint16(out[peOff+6:]))
	for i := 0; i < nsec; i++ {
		no := secOff + i*40
		if no+8 > len(out) {
			break
		}
		name := string(bytes.TrimRight(out[no:no+8], "\x00"))
		switch name {
		case ".idata", ".xdata", ".rodata":
			t.Errorf("段名未归一化: %s", name)
		}
		t.Logf("  section[%d] = %s", i, name)
	}
}
