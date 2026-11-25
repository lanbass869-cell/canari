# 不可变性矩阵：每个 registry 的承诺、机制、以及消费者看不见的差（2026-11-25）

> 这是"同版本换字节"那条线的 Table 1。所有引文为当日实取；没取得的标待核。

## 1. 为什么需要这张表

"把版本钉死"是一条通行建议，但它假设 registry 对 (name, version) 提供不可变性。
不同 registry 的不可变性其实作用在不同层级：有的保"版本内容"，有的保"文件名"，
有的只保"当前存在期间"。这个层级差别**消费者完全看不到**，但它决定了 fixed version 到底意味着什么。

## 2. 矩阵

| registry | 承诺的层级 | 机制上的破口 | 证据 |
|---|---|---|---|
| npm | 版本内容（存在期间） | 整包 unpublish 后 24 小时可重新发布；名称+版本号可被重建 | 官方 Unpublish Policy 原文，见 §3 |
| PyPI | 文件名 | 允许 yank（非破坏）而不是删除；文件名重复使用被上传层拒绝 | 机制存在（warehouse/forklift/legacy.py），原文待核 |
| MCP registry | 条目状态 | 可置 status=deleted；同名同版本能否重现待核 | 待核 |
| dsh.so | 未知 | 未知 | 待核 |

## 3. npm 的原文（逐字，2026-11-25 实取）

> "Registry data is immutable, meaning once published, a package cannot change. We do this for reasons of security and stability of the users who depend on those packages."

> "Once you have unpublished a package, you will not be able to undo the unpublish. If you entirely unpublish all versions of a package, you may not publish any new versions of that package until 24 hours have passed."

把两句放一起读，得到的是：**不可变性的作用域是"版本存在于 registry 的期间"，不是"名称+版本号这个坐标永久绑定某一份字节"。**

用户看到的是第一句；决定风险的是第二句。这就是落差。

## 4. 由此推出的一个规范建议

如果 receipt 说 clean，但该版本所在的 registry 允许"整包下架 24 小时后重建"，
那么这条 clean 的**有效期不该由扫描时间决定，而该由 registry 的不可变性等级决定**。

建议在 #1404 的 receipt 里加一个可选枚举：

| 值 | 含义 |
|---|---|
| immutable | (name, version) 的字节永久绑定 |
| version-removable | 版本可下架，重建后字节可不同 |
| name-recreatable | 整包可删，之后坐标可复用 |

消费者据此决定要不要把 clean 当成长期结论。这个字段现在没有任何 receipt 格式有。

## 5. 下一步（可验证）

1. 取 PyPI 上传层拒绝重复文件名的原文（读 warehouse/forklift/legacy.py 的报错分支）
2. 取 MCP registry 的删除语义（服务端 schema 里 status 的取值与可否恢复）
3. 取 dsh.so 的发布/下架规则

三项都取得后，这张表就能进论文；现在只有 1/4 行是硬的。

## 6. 代码层补充（2026-11-25 实取，比文档更硬）

### PyPI：文件名复用被代码级拒绝

`warehouse/forklift/legacy.py` 里有独立分支：

```python
# Check to see if the file that was uploaded exists in our filename log
if request.db.query(
    request.db.query(Filename).filter(Filename.filename == filename).exists()
)
.scalar():
    request.metrics.increment("warehouse.upload.failed", tags=["reason:filename-reuse"])
    raise _exc_with_message(HTTPBadRequest,
        "This filename was previously used by a file that has since been ","deleted. Use a different version. ")
```

含义：PyPI 维护了一张 `Filename` 历史表，**文件删除后名字仍被占用**。另外同内容（blake2_256）重复上传也会被拒。

→ PyPI 的不可变性作用在**文件名**这一层，且删除不会释放坐标。这比 npm 强一档。

### MCP registry：发布时按 (name, version) 拒绝重复

`internal/service/registry_service.go`：

```go
versionExists, e := s.db.CheckVersionExists(ctx, tx, serverJSON.Name, serverJSON.Version)
if versionExists {
    return fmt.Errorf("%w: %s@%s already exists", database.ErrInvalidVersion, serverJSON.Name, serverJSON.Version)
}
```

→ 发布侧是"坐标已存在就拒绝"。但**删除（status=deleted）之后该坐标是否释放**，取决于
`CheckVersionExists` 的 WHERE 条件。这一步待核；如果它不看 status，那 MCP registry 的
坐标占用是最强的一档（永久占用）。

### 三档归纳（当前证据）

| 档位 | 判定依据 | 目前命中的 registry |
|---|---|---|
| 坐标永久占用 | 删除后仍拒绝复用 | MCP registry（待核 WHERE） |
| 文件名永久占用 | 删除后文件名仍进历史表 | PyPI（代码已证） |
| 仅存在期间不可变 | 整包下架 24h 后可重建 | npm（文档已证） |
