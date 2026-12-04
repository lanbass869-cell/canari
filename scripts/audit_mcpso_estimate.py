import math

def wilson(k, n, z=1.959963984540054):
    if n == 0: return (0.0, 0.0, 0.0)
    p = k / n
    den = 1 + z*z/n
    c = (p + z*z/(2*n)) / den
    h = (z/den) * math.sqrt(p*(1-p)/n + z*z/(4*n*n))
    return p, max(0.0, c-h), min(1.0, c+h)

# 每层：有 repoUrl 的比例 + 死链率
strata = [
    ('featured',   1435,  97, 118,  1,  97),
    ('unfeatured', 19623, 174, 180, 12, 174),
]
print('%-11s %8s %10s %10s %14s' % ('stratum','N','has_repo%','dead%','dead 95%CI'))
est_lo = est_hi = est = 0.0
for name, N, repo_n, samp_n, dead, repo_checked in strata:
    hr = repo_n / samp_n
    p, lo, hi = wilson(dead, repo_checked)
    print('%-11s %8d %9.1f%% %9.2f%%  %6.2f%% - %5.2f%%' % (name, N, 100*hr, 100*p, 100*lo, 100*hi))
    est     += N * hr * p
    est_lo  += N * hr * lo
    est_hi  += N * hr * hi

tot_repo = sum(N * (r/sn) for _, N, r, sn, _, _ in strata)
print()
print('估计全站有 repoUrl 的条目: ~%d' % round(tot_repo))
print('估计死链条目: %d  (95%% 区间 %d - %d)' % (round(est), round(est_lo), round(est_hi)))
print('占全站 21,058 的 %.2f%%（区间 %.2f%% - %.2f%%）' % (
    100*est/21058, 100*est_lo/21058, 100*est_hi/21058))
