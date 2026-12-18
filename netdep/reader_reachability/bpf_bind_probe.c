#define _GNU_SOURCE
#define __EXPORTED_HEADERS__
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

#define INSN(CODE, DST, SRC, OFF, IMM) \
	(struct bpf_insn) { \
		.code = (CODE), .dst_reg = (DST), .src_reg = (SRC), \
		.off = (OFF), .imm = (IMM) \
	}

static int bpf_call(enum bpf_cmd command, union bpf_attr *attr)
{
	return syscall(__NR_bpf, command, attr, sizeof(*attr));
}

int main(void)
{
	char verifier_log[65536] = {0};
	struct bpf_insn instructions[] = {
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -32, AF_INET6),
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -28, 0),
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -24, 0),
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -20, 0),
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -16, 0),
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -12, 0x01000000),
		INSN(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, -8, 0),
		INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_10, 0, 0),
		INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_2, 0, 0, -32),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0,
		     sizeof(struct sockaddr_in6)),
		INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_bind),
		INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
		INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
	};
	union bpf_attr attr = {0};
	struct sockaddr_in destination = {0};
	int program_fd;
	int cgroup_fd;
	int socket_fd;

	destination.sin_family = AF_INET;
	destination.sin_port = htons(9);
	destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	attr.prog_type = BPF_PROG_TYPE_CGROUP_SOCK_ADDR;
	attr.expected_attach_type = BPF_CGROUP_INET4_CONNECT;
	attr.insn_cnt = sizeof(instructions) / sizeof(instructions[0]);
	attr.insns = (uint64_t)(uintptr_t)instructions;
	attr.license = (uint64_t)(uintptr_t)"GPL";
	attr.log_buf = (uint64_t)(uintptr_t)verifier_log;
	attr.log_size = sizeof(verifier_log);
	attr.log_level = 1;
	program_fd = bpf_call(BPF_PROG_LOAD, &attr);
	if (program_fd < 0) {
		fprintf(stderr, "BPF_PROG_LOAD: %s\n%s", strerror(errno),
			verifier_log);
		return 1;
	}

	cgroup_fd = open("/sys/fs/cgroup/reader-probe/bpf",
			 O_RDONLY | O_DIRECTORY);
	if (cgroup_fd < 0) {
		perror("open cgroup");
		close(program_fd);
		return 1;
	}

	memset(&attr, 0, sizeof(attr));
	attr.target_fd = cgroup_fd;
	attr.attach_bpf_fd = program_fd;
	attr.attach_type = BPF_CGROUP_INET4_CONNECT;
	if (bpf_call(BPF_PROG_ATTACH, &attr) < 0) {
		perror("BPF_PROG_ATTACH");
		close(cgroup_fd);
		close(program_fd);
		return 1;
	}

	socket_fd = socket(AF_INET, SOCK_STREAM, 0);
	if (socket_fd < 0) {
		perror("socket(AF_INET)");
		return 1;
	}

	if (connect(socket_fd, (struct sockaddr *)&destination,
		    sizeof(destination)) < 0 && errno != ECONNREFUSED) {
		perror("connect");
		return 1;
	}

	puts("IPv4 cgroup connect executed the guarded IPv6 bpf_bind branch");
	close(socket_fd);
	close(cgroup_fd);
	close(program_fd);
	return 0;
}
