package com.example.scabench;

import android.app.Activity;
import android.os.Bundle;
import com.google.gson.Gson;
import okhttp3.OkHttpClient;

// 공통 의존(okhttp, gson)을 실제로 참조한다. R8 축소가 미사용 코드를 잘라내므로,
// 참조가 있어야 이 컴포넌트들이 free release APK 에 남는다(정답=실제 빌드 결과).
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        OkHttpClient client = new OkHttpClient();
        String json = new Gson().toJson(client.toString());
        setTitle(json);
    }
}
