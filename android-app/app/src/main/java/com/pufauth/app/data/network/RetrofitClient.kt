package com.pufauth.app.data.network

import com.pufauth.app.BuildConfig
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

/**
 * Retrofit client singleton with certificate pinning and logging.
 */
object RetrofitClient {

    private var retrofit: Retrofit? = null
    private var baseUrl: String = "http://192.168.0.101:3000/api/"

    fun setBaseUrl(url: String) {
        var cleanedUrl = url.trim()

        // Comprehensive URL scheme fix
        if (!cleanedUrl.startsWith("http://") && !cleanedUrl.startsWith("https://")) {
            if (cleanedUrl.startsWith("http:")) {
                cleanedUrl = cleanedUrl.replaceFirst("http:", "http://")
            } else if (cleanedUrl.startsWith("https:")) {
                cleanedUrl = cleanedUrl.replaceFirst("https:", "https://")
            } else {
                cleanedUrl = "http://$cleanedUrl"
            }
        }

        cleanedUrl = cleanedUrl.replace("http:///", "http://")
        cleanedUrl = cleanedUrl.replace("https:///", "https://")

        if (!cleanedUrl.endsWith("/")) {
            cleanedUrl = "$cleanedUrl/"
        }

        baseUrl = cleanedUrl
        retrofit = null // Force rebuild
    }

    fun getApi(): PufAuthApi {
        return getRetrofit().create(PufAuthApi::class.java)
    }

    private fun getRetrofit(): Retrofit {
        return retrofit ?: synchronized(this) {
            retrofit ?: buildRetrofit().also { retrofit = it }
        }
    }

    private fun buildRetrofit(): Retrofit {
        val loggingInterceptor = HttpLoggingInterceptor().apply {
            level = if (BuildConfig.DEBUG)
                HttpLoggingInterceptor.Level.BODY
            else
                HttpLoggingInterceptor.Level.NONE
        }

        val clientBuilder = OkHttpClient.Builder()
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .addInterceptor(loggingInterceptor)
            .addInterceptor { chain ->
                val request = chain.request().newBuilder()
                    .addHeader("Content-Type", "application/json")
                    .addHeader("Accept", "application/json")
                    .build()
                chain.proceed(request)
            }

        return Retrofit.Builder()
            .baseUrl(baseUrl)
            .client(clientBuilder.build())
            .addConverterFactory(GsonConverterFactory.create())
            .build()
    }

    /**
     * Enable certificate pinning for production.
     */
    fun enableCertificatePinning(domain: String, pin: String) {
        val certificatePinner = CertificatePinner.Builder()
            .add(domain, "sha256/$pin")
            .build()

        val loggingInterceptor = HttpLoggingInterceptor().apply {
            level = if (BuildConfig.DEBUG)
                HttpLoggingInterceptor.Level.BODY
            else
                HttpLoggingInterceptor.Level.NONE
        }

        val client = OkHttpClient.Builder()
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .certificatePinner(certificatePinner)
            .addInterceptor(loggingInterceptor)
            .build()

        retrofit = Retrofit.Builder()
            .baseUrl(baseUrl)
            .client(client)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
    }
}
