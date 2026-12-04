// SPDX-License-Identifier: MIT

//! Throwaway, purpose-generated host-key fixtures (ssh-keygen -N "" -C
//! "zig-libs-ssh-test-fixture") for `server.zig`'s tests and
//! `stackprobe_test.zig`. Never used outside the tests.

pub const ed25519_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    \\QyNTUxOQAAACAbXh+0xX5CqQGbodRtCemLNds0YSHGSbliNLhNrJtVowAAAKBLNuLfSzbi
    \\3wAAAAtzc2gtZWQyNTUxOQAAACAbXh+0xX5CqQGbodRtCemLNds0YSHGSbliNLhNrJtVow
    \\AAAEAT1J99c1Kuebn+/em6EEfb1f4ugX6800dEkxIiGL7b1hteH7TFfkKpAZuh1G0J6Ys1
    \\2zRhIcZJuWI0uE2sm1WjAAAAGXppZy1saWJzLXNzaC10ZXN0LWZpeHR1cmUBAgME
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ed25519_pub_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIBteH7TFfkKpAZuh1G0J6Ys12zRhIcZJuWI0uE2sm1Wj";

pub const rsa_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
    \\NhAAAAAwEAAQAAAQEAsTT0LyOIfVddUOIh7ipZkRnSCOkePGSxxPc/2vu1OlM+JT+igdyT
    \\b9h42yQTw9vG2P2uStEmiaasYGAjENl+eK1bOzTWMUwlBUi4zVXN9CxxWUZmLl59u9Y9uz
    \\uM0wDMdEWSQ5iLSOfcIHMnJwy5tKBZj71ejcNFkfAlcN8kT9jR1eqlMBfhH8OJLRLUbLXr
    \\Jlnjyi9Ao6Ki3HoP+65KZKCma0powh1Vo0crCNc0cYdG4vnoBUYOvg7iL3GtW99Yg8pg7z
    \\h7GAq2+gKPnCEoZMjOu+NZ4yQw8dW25SeahszGNxLRteoek6d9lJHvbtrdzMLE/ci7/Pe0
    \\cveoowVLwwAAA9DfoGmR36BpkQAAAAdzc2gtcnNhAAABAQCxNPQvI4h9V11Q4iHuKlmRGd
    \\II6R48ZLHE9z/a+7U6Uz4lP6KB3JNv2HjbJBPD28bY/a5K0SaJpqxgYCMQ2X54rVs7NNYx
    \\TCUFSLjNVc30LHFZRmYuXn271j27O4zTAMx0RZJDmItI59wgcycnDLm0oFmPvV6Nw0WR8C
    \\Vw3yRP2NHV6qUwF+Efw4ktEtRstesmWePKL0CjoqLceg/7rkpkoKZrSmjCHVWjRysI1zRx
    \\h0bi+egFRg6+DuIvca1b31iDymDvOHsYCrb6Ao+cIShkyM6741njJDDx1bblJ5qGzMY3Et
    \\G16h6Tp32Uke9u2t3MwsT9yLv897Ry96ijBUvDAAAAAwEAAQAAAQAtWwZcwlV+70t9FkPk
    \\94XxM5CkozYP8x3k8fuwCti50vCHDCCF6HT8HYXhYPyGFsxwYY2orJuWg8h+6lxPRbuvG3
    \\/MSZvBBmI7Vf+m3p1WL8HbPb+NgrXfy9gFAhrrLrslz2C+WF7eDCo1TAPrZMBrUNdbiPaY
    \\hjBaSALtPs/Gd6Tl34dr7sf0egcJhEInYtYV5HwOMvVlyZ4oQWejvV9mr9dPd/46YZtAno
    \\JktXCjtkqAoWClgp1QUb5vbb+HMtuzHVFUtzyQ3iTFA4Nw0uMuumNyNgHIPIEoNZrK2ugU
    \\ylXZOX8PSJuD4kXvd6Pa9cyuQKsqGuS3gxy0dx3Sa9IxAAAAgH/wPnFcrOrAPoLklNtk/b
    \\mudndObm73psJlWpiqv5R6Ydxa3Lnk4pcijFx/QoddlEHPKXEsCXXSwDyQSkPzY6/Zm/Gh
    \\lQNpJpXfvF237eJ4N3/x4FdvP30XV2LM15P16a9rTGDU9/lfspx3DWskKDvMN8XjSoEleE
    \\2D6w732aSfAAAAgQDnZIzPFadc1axuEv7Duj2KsVEGoYHK6zcJuhMtlelqi+nlgx9roPSS
    \\oXxc5wQEG/tPh7pTfETpp4OTAcih2e1bHy1RjLjuDa6ClXkYt3ex7IfQ9FCly/uHNKPBJi
    \\EKR8mqwC+FuAs0U+7LnNLRI7FKreiwHGZ7KnjBCPZyYJoF/QAAAIEAxA0+QV7uVgb4MWvk
    \\VORUlLPAZu5kk3gnKl3mE7yIHYiSJ+8bfM2mT2lNALDcO9LsO94S2AoZbc+nEvfgEGhMuO
    \\Yb4M407p9NvfmEe2+hUBuPjlRTLzAPw+MAhvg7K+uV0tsbNiAAQ9Piquu6D9D7fWMU6LtR
    \\+MAP9t6jMgYUZL8AAAAZemlnLWxpYnMtc3NoLXRlc3QtZml4dHVyZQEC
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const rsa_pub_b64 =
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQCxNPQvI4h9V11Q4iHuKlmRGdII6R48ZLHE9z/a+7U6" ++
    "Uz4lP6KB3JNv2HjbJBPD28bY/a5K0SaJpqxgYCMQ2X54rVs7NNYxTCUFSLjNVc30LHFZRmYu" ++
    "Xn271j27O4zTAMx0RZJDmItI59wgcycnDLm0oFmPvV6Nw0WR8CVw3yRP2NHV6qUwF+Efw4kt" ++
    "EtRstesmWePKL0CjoqLceg/7rkpkoKZrSmjCHVWjRysI1zRxh0bi+egFRg6+DuIvca1b31iD" ++
    "ymDvOHsYCrb6Ao+cIShkyM6741njJDDx1bblJ5qGzMY3EtG16h6Tp32Uke9u2t3MwsT9yLv8" ++
    "97Ry96ijBUvD";

pub const ecdsa_p256_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
    \\1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQhQ4cvIpboplGvcFaBMW/jRedkPGqA
    \\788x4sH6ZuTBr50cBzpO6S9EcxxJZRQ1ECG/aPPtAXnR6u2RRv87CKlWAAAAuOihgOPooY
    \\DjAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCFDhy8iluimUa9w
    \\VoExb+NF52Q8aoDvzzHiwfpm5MGvnRwHOk7pL0RzHEllFDUQIb9o8+0BedHq7ZFG/zsIqV
    \\YAAAAgTLRrzZQ6+kQBqIBZfCRC//prU3BuTHo0BDNBErPc11cAAAAZemlnLWxpYnMtc3No
    \\LXRlc3QtZml4dHVyZQECAwQFBgc=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ecdsa_p256_pub_b64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCFDhy8iluimUa9wVoExb+NF" ++
    "52Q8aoDvzzHiwfpm5MGvnRwHOk7pL0RzHEllFDUQIb9o8+0BedHq7ZFG/zsIqVY=";

// Passphrase-protected fixtures, for the encrypted-container
// loaders. Recipe (OpenSSH 10.2p1; 4 bcrypt rounds so a test run stays fast):
//   ssh-keygen -t ed25519 -a 4 -N 'zig-libs test passphrase' -C enc-ed25519 -f k_ed_ctr
//   ssh-keygen -t ecdsa -b 256 -a 4 -N 'zig-libs test passphrase' -C enc-ecdsa -f k_ec_ctr
//   ssh-keygen -t ed25519 -a 4 -Z aes256-cbc -N 'zig-libs test passphrase' -C enc-ed25519-cbc -f k_ed_cbc
pub const enc_passphrase = "zig-libs test passphrase";

pub const ed25519_enc_ctr_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAACp5Po6
    \\wevGELav/wD7UAAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPtX6m7TBluXaQ/3
    \\oT9G+7lKQo/fq9Mqlnkjj/KGJ0VVAAAAkOx+aNW8mTM8M9KzpdLxcQdmR9w85Uhs37Zg1i
    \\xAgr2KFO//4wLPbWK0J3K10ven/2dO3MCO2yL0iRnwFiaYJucukNNpxv3UmSdfQOSEcSRz
    \\YTvK0xgucBaKoKbS9aDuTPBmuCokpsO0/O1AzLdfsrmCPAU2jVY/pfFOIiXj9rZQ8KjpYm
    \\OA4vdJYwKlwySnew==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ed25519_enc_ctr_pub_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIPtX6m7TBluXaQ/3oT9G+7lKQo/fq9Mqlnkjj/KGJ0VV";

pub const ecdsa_p256_enc_ctr_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABA1DBK1M7
    \\EnXY7RRr1mqpyKAAAABAAAAAEAAABoAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlz
    \\dHAyNTYAAABBBFoWEw5n9h7aJ0kLFCysEaq1IKFIGfRcrFuFpL+qfZ6jI+a0l15pxr6EZF
    \\peyeMTcDCCQiDMCOdQ/OFYmoh62NcAAACwBSz0fiZ0xEIxZLqpf4NpDosv0eG9vlM9ZIpL
    \\Op6NdSLjQw3Xz9+s69z1WKZgY/KfwwSCJcxWpa9HtTfOobTTyzlwF1xkvtxXFXH4BubDf7
    \\r9vqcznfeIGBvVCrUAdprJ3r/ox8/v5OIGScuM1h8NuB0XJGIWayWU0KTIiHOJkSFmfxEC
    \\YtB92nKowk255cZlVOJNE2pyYYDe8bO4YvdwG1tQ6PBzpO+rx+STEXj/+18=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ecdsa_p256_enc_ctr_pub_b64 = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFoWEw5n9h7aJ0kLFCysEaq1IKFIGfRcrFuFpL+qfZ6jI+a0l15pxr6EZFpeyeMTcDCCQiDMCOdQ/OFYmoh62Nc=";

pub const ed25519_enc_cbc_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jYmMAAAAGYmNyeXB0AAAAGAAAABBLHD6R+D
    \\8SdiV15fyIAeE7AAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIEq8T4lwqJnsth2z
    \\VWfVYPezBwn3eAW27HziuxxfgpFSAAAAoDVXlMl5rpmjHKFpZzwbUMKw8A4ZcF4kICbC4Z
    \\iJ7UgZj027jGchq3b5VVvF2ZWXWKT9HhLSSo1LRaOv2Efb4vqY3AHhH1FcGyihUR0XARwU
    \\e91EiUiTliYYKN78YzxMUv6E1hOlp+mmHzX5F2fTwJQoRsl2SE6kKXKfaaS+EybVIhFvOC
    \\wXgPSCblxoVA6t/fvIytLj6soZp1GfHSiCjk8=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ed25519_enc_cbc_pub_b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIEq8T4lwqJnsth2zVWfVYPezBwn3eAW27HziuxxfgpFS";

pub const ecdsa_p384_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
    \\1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQSxj+euKAsyQjR6bVdXkUiJb4O5Oav8
    \\xmmrwclXZijLFShdQnpu0ggC0260/kV8X2hFixCHj8S82L7FHQv5/ajrTbRM3dr4Raw2Ny
    \\n1XA+j9ZbD8A9jAcdgquI33GtpB/wAAADoiRzE0okcxNIAAAATZWNkc2Etc2hhMi1uaXN0
    \\cDM4NAAAAAhuaXN0cDM4NAAAAGEEsY/nrigLMkI0em1XV5FIiW+DuTmr/MZpq8HJV2Yoyx
    \\UoXUJ6btIIAtNutP5FfF9oRYsQh4/EvNi+xR0L+f2o6020TN3a+EWsNjcp9VwPo/WWw/AP
    \\YwHHYKriN9xraQf8AAAAMQCMj3GmquDQTSNyJ6FMKYpSBIv2NELSZAcIVh5bk9ClWvfgPq
    \\MoljAfP2kBqnYw8zIAAAAZemlnLWxpYnMtc3NoLXRlc3QtZml4dHVyZQECAwQFBg==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ecdsa_p384_pub_b64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLGP564oCzJCNHptV1eRSIlv" ++
    "g7k5q/zGaavByVdmKMsVKF1Cem7SCALTbrT+RXxfaEWLEIePxLzYvsUdC/n9qOtNtEzd2vhFrDY3" ++
    "KfVcD6P1lsPwD2MBx2Cq4jfca2kH/A==";

pub const ecdsa_p521_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAArAAAABNlY2RzYS
    \\1zaGEyLW5pc3RwNTIxAAAACG5pc3RwNTIxAAAAhQQBDt7L6tnuRt3frOAZ6Z8X3u2W1vLL
    \\uKZI5kc+/xnYn7qsXneC+sDy3YNLuzsZsfyoZS3JKD7VihQk1wtFxRkqjeEBJq646zKzte
    \\0XosxIUCzPSfUr6ZIm1abn88mFbWPMB2hhfHPCT28baddNhOJeNV+RXRFngySHdaNyqYYI
    \\3VIKn2AAAAEYtlKHj7ZSh48AAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQ
    \\AAAIUEAQ7ey+rZ7kbd36zgGemfF97tltbyy7imSOZHPv8Z2J+6rF53gvrA8t2DS7s7GbH8
    \\qGUtySg+1YoUJNcLRcUZKo3hASauuOsys7XtF6LMSFAsz0n1K+mSJtWm5/PJhW1jzAdoYX
    \\xzwk9vG2nXTYTiXjVfkV0RZ4Mkh3WjcqmGCN1SCp9gAAAAQgCgkg/wLvtTi5rcTT74RZF3
    \\u7CScLr1aWTAYQY76+bF1HPodQFnLMgE3gVgrW8S8a21I2ptvUEXqk7NXnNfvc1LAQAAAB
    \\l6aWctbGlicy1zc2gtdGVzdC1maXh0dXJlAQ==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;
pub const ecdsa_p521_pub_b64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAEO3svq2e5G3d+s4Bnpnxfe" ++
    "7ZbW8su4pkjmRz7/Gdifuqxed4L6wPLdg0u7Oxmx/KhlLckoPtWKFCTXC0XFGSqN4QEmrrjrMrO1" ++
    "7ReizEhQLM9J9SvpkibVpufzyYVtY8wHaGF8c8JPbxtp102E4l41X5FdEWeDJId1o3KphgjdUgqf" ++
    "YA==";

// ── ssh-mldsa44-ed25519 (2026-12-04) ──────────────────────────────────────
//
// Made by OpenSSH portable 7eb0ba1cb (OpenSSH_10.6p2, `tools/openssh.Containerfile`)
// and printed as this Zig source by `zig build interop-ssh -- --capture`
// (`tools/interop.zig` `capture`): `ssh-keygen -t mldsa44-ed25519 -N "" -C
// zig-ssh-kat`; the same key re-encrypted with `ssh-keygen -p -N
// "correct horse battery staple"` (`mldsa44_ed25519_enc_passphrase`, bcrypt +
// aes256-ctr); and `ssh-keygen -Y sign -n
// zig-ssh-kat` over `mldsa44_ed25519_sshsig_msg`, an SSHSIG (OpenSSH
// `PROTOCOL.sshsig`) whose inner signature is OpenSSH's own hybrid signature,
// so our verifier is checked against a signature it did not make.

pub const mldsa44_ed25519_enc_passphrase = "correct horse battery staple";

pub const mldsa44_ed25519_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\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
    \\-----END OPENSSH PRIVATE KEY-----
++ "\n";
pub const mldsa44_ed25519_pub_line =
    \\ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAbQYPvmUyXPFJb/0s//yHLElPvfUIljH672xeRt7UT0gmEFES3RTua5W4+diYDznvftWs98/KvGMsEZOm3Do8gPKK0LmmSTQn1dd1ubyqZKfbW2RvqBC5uUvGkyuUNUP80M6/7IgW9WpJZBb77Fep/WXZQzaaUTDTza/v9WljO/rOh66B/HGrdkYrjmM7h+WiOj/eaoB7pammn8ecaBRkvFgWEZcDhLC4AG9QZid24SCT3e/E8dhzyxHzxYkhaiksf1nRXovOiNpg6LSfx31WIm5uQPx2G8OUkOZ7vJrSm8KhY451EkItrODTr32Ae7CTIYV+KF74HxjbhAxVsFDkaybLIySg9ledWBcwKHriV+MPRwZcOoAIFGxiW+L31UOAms6CE+h4SyjGj+KnB9EMIWnfwYtRzaONoMQv1FBM+l43+VwaKIVe+QCEaQPKNNEW6zE2tmn3Wt15hkKIgys3RBUVuFxsJtWSJvZN8ZvGkZ2A+KB2mLOdLpmFXQrx/3qhTu38yB4AZHVpIOLtihP8n0uHhAku0TW3LdRvlmAPKLIT7qct6SVi5KG1Mz2Yp3OeaZT4ZNUeg2T3qcjCDkO3LfVGLenY5wPiHdPkWw+MhBXBc4ypIeEVTsbCsye97j6jrJbpgZEqYyCkbHk9JZMj7Ayw2Yr9MOwiwcGC4RMBzH/It3ZBnMUAwVmU+5TdV3CGwIATI1fM84EXgmLUzEG0//1WpYZrGg1y7eyM2ds818MJFeTlgtAhesmwZR3XGZvM2q/9vWWOzloZ+k+h5Y2iwk676+HkDjCIEV6eMzPdlR0ZyXR2KKmIYSErux+U8F0mvf7EaIM0yzhfFVDL8irJ366c4gwIE3rrI6NB9n1GzXq6Gy2HS+DPxv5pqFYzQmEa0lWUE7f0t9MAaPqD5XFNDWHy2QeJ/pP3RtgHWyOW/oMaAJR2U286oqxvg5pyh9Ws19Mf1rEnav1iB6KkJCTwuC3ShBR+txdQQijXC5ct9j6iUpY1cJztVfzTu3Nb3T198NZjNKh6q/FE6xTY87/KGzuK+4hEY0152E4a+JqNWrUAr2W2zmZizvWQMsmo7x/ciR8qON9rtueA9q7gHqnBreli2K+tL5IuIJFtKQMJe1zMbWfjO/Ju4vXzuGqVXjcM1hdrj/xWii2S+SxP8a4k09BE/7JsUdlrFwgCrh8pl7yx0Tu2qU3ih3UCrLOqc6ai0T+A8agxUZAeo1h0NEHc7esGYGnog/mPjk0FWJ/0JNBp2LM5ZbqFA2bKl7/q57pX3tloKLrI/Z2VHeIJit1VN33OOl0H9DGM1W/u9hl6N9qkl660OTP/GnTcjFpBGpZZlvJ+OZmLhucw3HkmwPiaCYW+s+TTjgr1i/ixcXF+8NB1J3d3mDpSmlKWBTJdOI2BACJIrnXaK3F7lq1F85Rbx6Y/saIn1IgWdMnzDV5qRl3DjRa05nhFOa1W5Ti2htWXsgwSyTRCA84MvDo92+pOtXyEsaIIkBFSfYwKaU0Rus/bSevrod5608yXRIY+vPRoO6K095QT5qFiBNb15T3ZWkCDkqlNHWUZPHbE6RvJQuIBmS+GdPykR7m5rOIpyCEzZHbAcXCVwNNNVfTIsXKNm/N8YXVwc4rp0Z3wILzn5qNWqnbbFP79oNdIuXyLYLzW+guEDjHEnFFRShBYc/cB6weU9GefEdFFnlZyrRQvU9owUrEVBxwawmPv/+7fhokNTKGwo1+0g4NwmTr6jUKTabcdKxDAkyKGPwNLjQBnIj4NMkbE7oTZmeSoSzB+qkVW zig-ssh-kat
++ "\n";
pub const mldsa44_ed25519_enc_key =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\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
    \\-----END OPENSSH PRIVATE KEY-----
++ "\n";
pub const mldsa44_ed25519_sshsig_msg =
    \\zig-libs ssh-mldsa44-ed25519 known-answer message
++ "\n";
pub const mldsa44_ed25519_sshsig =
    \\-----BEGIN SSH SIGNATURE-----
    \\U1NIU0lHAAAAAQAABVsAAAATc3NoLW1sZHNhNDQtZWQyNTUxOQAABUBtBg++ZTJc8Ulv/S
    \\z//IcsSU+99QiWMfrvbF5G3tRPSCYQURLdFO5rlbj52JgPOe9+1az3z8q8YywRk6bcOjyA
    \\8orQuaZJNCfV13W5vKpkp9tbZG+oELm5S8aTK5Q1Q/zQzr/siBb1aklkFvvsV6n9ZdlDNp
    \\pRMNPNr+/1aWM7+s6HroH8cat2RiuOYzuH5aI6P95qgHulqaafx5xoFGS8WBYRlwOEsLgA
    \\b1BmJ3bhIJPd78Tx2HPLEfPFiSFqKSx/WdFei86I2mDotJ/HfVYibm5A/HYbw5SQ5nu8mt
    \\KbwqFjjnUSQi2s4NOvfYB7sJMhhX4oXvgfGNuEDFWwUORrJssjJKD2V51YFzAoeuJX4w9H
    \\Blw6gAgUbGJb4vfVQ4CazoIT6HhLKMaP4qcH0Qwhad/Bi1HNo42gxC/UUEz6Xjf5XBoohV
    \\75AIRpA8o00RbrMTa2afda3XmGQoiDKzdEFRW4XGwm1ZIm9k3xm8aRnYD4oHaYs50umYVd
    \\CvH/eqFO7fzIHgBkdWkg4u2KE/yfS4eECS7RNbct1G+WYA8oshPupy3pJWLkobUzPZinc5
    \\5plPhk1R6DZPepyMIOQ7ct9UYt6djnA+Id0+RbD4yEFcFzjKkh4RVOxsKzJ73uPqOslumB
    \\kSpjIKRseT0lkyPsDLDZiv0w7CLBwYLhEwHMf8i3dkGcxQDBWZT7lN1XcIbAgBMjV8zzgR
    \\eCYtTMQbT//ValhmsaDXLt7IzZ2zzXwwkV5OWC0CF6ybBlHdcZm8zar/29ZY7OWhn6T6Hl
    \\jaLCTrvr4eQOMIgRXp4zM92VHRnJdHYoqYhhISu7H5TwXSa9/sRogzTLOF8VUMvyKsnfrp
    \\ziDAgTeusjo0H2fUbNerobLYdL4M/G/mmoVjNCYRrSVZQTt/S30wBo+oPlcU0NYfLZB4n+
    \\k/dG2AdbI5b+gxoAlHZTbzqirG+DmnKH1azX0x/WsSdq/WIHoqQkJPC4LdKEFH63F1BCKN
    \\cLly32PqJSljVwnO1V/NO7c1vdPX3w1mM0qHqr8UTrFNjzv8obO4r7iERjTXnYThr4mo1a
    \\tQCvZbbOZmLO9ZAyyajvH9yJHyo432u254D2ruAeqcGt6WLYr60vki4gkW0pAwl7XMxtZ+
    \\M78m7i9fO4apVeNwzWF2uP/FaKLZL5LE/xriTT0ET/smxR2WsXCAKuHymXvLHRO7apTeKH
    \\dQKss6pzpqLRP4DxqDFRkB6jWHQ0Qdzt6wZgaeiD+Y+OTQVYn/Qk0GnYszlluoUDZsqXv+
    \\rnulfe2Wgousj9nZUd4gmK3VU3fc46XQf0MYzVb+72GXo32qSXrrQ5M/8adNyMWkEallmW
    \\8n45mYuG5zDceSbA+JoJhb6z5NOOCvWL+LFxcX7w0HUnd3eYOlKaUpYFMl04jYEAIkiudd
    \\orcXuWrUXzlFvHpj+xoifUiBZ0yfMNXmpGXcONFrTmeEU5rVblOLaG1ZeyDBLJNEIDzgy8
    \\Oj3b6k61fISxogiQEVJ9jAppTRG6z9tJ6+uh3nrTzJdEhj689Gg7orT3lBPmoWIE1vXlPd
    \\laQIOSqU0dZRk8dsTpG8lC4gGZL4Z0/KRHubms4inIITNkdsBxcJXA001V9Mixco2b83xh
    \\dXBziunRnfAgvOfmo1aqdtsU/v2g10i5fItgvNb6C4QOMcScUVFKEFhz9wHrB5T0Z58R0U
    \\WeVnKtFC9T2jBSsRUHHBrCY+//7t+GiQ1MobCjX7SDg3CZOvqNQpNptx0rEMCTIoY/A0uN
    \\AGciPg0yRsTuhNmZ5KhLMH6qRVYAAAALemlnLXNzaC1rYXQAAAAAAAAABnNoYTUxMgAACc
    \\8AAAATc3NoLW1sZHNhNDQtZWQyNTUxOQAACbQZfdzjoHf01upBTq9d7nEEgrtV1xaGmnW8
    \\WGxV6cbxLOYu4+oDvxW04dNJAtsenL1BpN6wDyUp4GkvGyCfmWf4SVY9n3GcWMJtlBIVgG
    \\AtlKh/A3nhGpFKkPf2sD9hq/gSTnVtK/v9XiW+1I/jobcRwd7J6npMUTFkgTtNAouSix3c
    \\3yACOwGnwIIpMSTGxh/ketFmZrrpwQv7C7OJRSqmQGU5J1jFujwbH18BD9/xFDY6Yxf+W8
    \\W2N1lH4Sugf0zGF+dsY1fV33XOhqNFJxuiIa4pSlRTnEcDQejV7TzwP8/vQynBg6Vzl1zr
    \\BHh7aTKxSYLYKzPvSTONnOrSTqrxMO9/qNztzvITXqas0/IOE3UxqwTUSPHDbbGzW9BOFc
    \\QFfq9736BFVDmMrR67aOdkYVgpYkkItJZh2R46ZubpdmVBtVXfXt93AuwLmV0iMnTN3Nr1
    \\3I/Dr61MMqifxyo7mcIhKmRGgB2S4Nsh9OpyV2vLrZxMGlpbMfCaU8FlBPmxrWRfCa2Oyi
    \\yNzLRMu/7r3QgczAOpto06+IArUM2/FHNv0oEREHr7IfVY0IZRlBTIb9B8rjUHA2N+k0sa
    \\pz4hiTCEH7LLtGHcPy9ib9NcioxRRAyxEd+50ljXXEv6gbpNSJMisWyFW0b+KKbIj6JaEt
    \\ZsuIl5GanhX4weTZFIvK+cUG0/OY+CnhsRWq8CWmazePC5iBSwx3AYv7yPxVr0D242yexn
    \\F28TWmWQutm9Ff0LyFRHIOsXhoYZm+pPmKg3RrAGL7xfDsPsyRSI88pY7unHFqaVeh0ske
    \\oqm8W/rwcj/T8CEzDlKxQk9PfZBmypXyrVFdS6DSoLCCQOxTTAng3P1RtqvEF1kSUVg7Gj
    \\OKskKOu3xPTN+TMdT3VjItRydRBbBs5IZKDay02+dMxM5aYsHSzByW1Oc4Iav/y0IKOE5g
    \\A7x0P+CtLfgFOH+E+M6iVh8wtOjhMpirjvMaGfSlyx7zghVvJsw5k/PAQGiAkRYGFfYc3T
    \\A/kP4abajQw0yv+7bbz4VS+wpdXXNbu/g1rP9WhgxA4wHxoJ3f2DmHMtELlRmxIrv0OR2f
    \\tAM5dmyUpEO+GSZ34K7dWhrF/cVKu9JyE6/Y6ff0FVWDin3UheOAX5O/t2BTFxvU8AjOIW
    \\Z+rfOX9OZriJjDIFkxGpAJ3xeY611TV0oEgkr+xuYdSIQBLgNwdKGrJmoYHPccG1u1xDIo
    \\R2/KiNU4hgy1vsCHBkCjlFzDi6w81rX+r00hhTzD9ocoSdFaRiS2nfKgZmSrM73f4ZWOx1
    \\CBqWZDw/pP9yw+3M3VkFCyXGl2HJXQuj9mbLReoM8Vp42f6/QuC6i5jqLiEpnTkuaXkOi7
    \\tuw0Q/1Lj91J60+9NTUogFeMD6k2OKfLMaLtv4bNl0Tf1jxkQhGWwAf6/njoMjhfGkoeyB
    \\fRf/bJVGF5vy1awQHpsrskHqyriEsxzb/pU4dT6fNWpr4bXcj+rgfokKqcJhkvSFQxwbrJ
    \\cid+X6ohMeNmnIHRhEK0pRlKSbiDV/irczZvhSTA/JgZONWdz7dK2xgK2Ul7yyRX0nFhdP
    \\m32fRz5SjfM7U6/C0jfOY3I66jBj2nct4PbJLRGIf6I1QyjfiZoHneHkLpgkXYSGNDGkFR
    \\GWUfBvnPlJjy+hsKlSQJsV9tTMv6muNNXaKGccAQu7LOZ6tFmeFaY75s7/ba5Br1xcbO15
    \\3k1oG3xoLFXSmwtkbOwsL3pcqwL/kdsrC5rBYH4TQYFkPjgWd78ULfbJ+vLAzEQS0oCBx7
    \\VubFuXOPFbnw2TiSXcKc70KqljAVsRZ3ItGrDCw5uWmJYT1k/yQ1iSdu2MAyVaj/LFNZ2I
    \\EOpHZPsHI3BbpmFPu5fzPGKelO+m51VCTOh3aNFA6l2v8kALBbSHLSOaXBdwFT2m5Ndj3/
    \\yUPKcI3PfL3DaeViApjQ1bLfPi8fgc3vPT+ZVDzznoPDaA8UBl6OsQYceN8acc4WGqRiF6
    \\dBrEJv5TSlhPNFfK3X6YWZUVc04KYO0jpvghcaMTZ/E9qmB7jSYtFHCA9Kii26t+IaeV9f
    \\AOMHMZ1o+3AjFNyDxhRNpPCl1mCNSwjurJNQ94m9xZS9xHqoIzGk/BHvsWnU4byMZLnmYZ
    \\cyX4ZLuoR8kbCb/HptsAjwkQ/lnMHYV4OBwF/WNDFOPpS9GGJGm87FoMD61gyMrz9clrbh
    \\w9DCkXETOPb4tKw2kFIEQ1bSP0hQXhftYyTCOeHHgBR10XEYJnOSkZX/Fq4kfnPGfH899x
    \\QztKVTxMQ/er6ZGrHQHiCEMlIZhYDG3auaaTmswnMZ13fFLFTSeZcGsTkc8p8RKo7vW22U
    \\rFVhLNjCv6Yj+D7qGfTO+Ovr6e4I0b62ceuD2JG0no8YK9YS9X6dVmChhYdRwUSCm5AktU
    \\pQPxxKeXmqqIUmkIGKfeCyID1QnedZNZ19XmG+cUsmX/SjrOHMQZ4bUzI6/Kf2aNBTTbRX
    \\7pduwPmOBqcByEBg7AU2y6+MS9cdB3+mflIDG8+oxqbEt9mwF1P9HxPbQOZ/xbhUIL45OL
    \\4MHffN0U9cmbzsYyLiqZKDUopu5Sh0Srg2a9dK6M5AUX8Ib+1WjvTLKhv4who3HsbjaIVe
    \\WlNNSdKO4+ZreTqbRYtv1ZTH6exUAr/icV9MM5nKn/b72QRJlAFI9m5keKOnx7HZS3UJlK
    \\NO2/s5TSeAXxm8lFl6+A5T+rlv1vCxTlKHv5IEo7xwsE6bbufDG3uYJoLzqEXapHJiwL4t
    \\6T/REa8kn4HCMwhdolrNk62/lZxLLra08Q/Nc5vsB/CdRO2kUcWU+n7KtF6FlpIan/x/dT
    \\u+F5im1efD4Jm2NPd5oMa/f4KQomCThcKwN3XWQhgagDLiVjMvdjhV9Fnhg4er9Mx/wDiy
    \\kvW4R3BJ5MjBiaVkVo/nBn32kEjDIh5Ly9nkRtBSo+GZhgeQlQ/3ChMYRtsdxo2ot/RC31
    \\pkohZkbwWNT9qOJCb4hqyEj4kFgYwrvQBxI0u7eRKUyDPfr8qR+rNyADZS7rS0J2E9vu7u
    \\MERUZzEyoECnnwtAY0EY1HPsgQec6mBTg4xclHxvdZz61As4PQB0FMnVoUCtObRuetSFIm
    \\wgYZICgpRGp5gKPE4ej9ICElK0dQYWahx8rf5/gJCg8QHSk/TVdqbG6FnKOsu/b4HiFWYp
    \\qtrrC1wsvm6AAAAAAAAAAAAAAAAAAAAAAAAAAADhwvPDbuisD/kIFiVqBwPR2CZC/GFrCP
    \\mMf8zMCI1q6OEJf2uPzBCD4PNqhbLarR6lKQb0prTZb0vn2UPuU6BhQUGA8=
    \\-----END SSH SIGNATURE-----
++ "\n";
