package com.example.scabench;

import retrofit2.Retrofit;

// paid 플레이버 전용 소스. paid 배포 구성에만 있는 retrofit 을 참조한다.
// free 배포 구성에는 retrofit 이 없으므로, free 정답에도 나오면 안 된다(스코프 함정).
public final class PaidClient {
    public Retrofit build(String baseUrl) {
        return new Retrofit.Builder().baseUrl(baseUrl).build();
    }
}
